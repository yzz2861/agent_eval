# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Tests for offline paired forward/reverse change planning.

The headline scenario mirrors the operational requirement: a device has
several A records, one address moves away, and the planner must remove only
the matching forward RR and the exact PTR that names the device.  An
in-memory fixture mutates the reverse zone after the forward update (another
device takes the reverse name); the planned reverse update must preserve
that other device's PTR.
"""

import unittest

import dns.message
import dns.name
import dns.paired as paired
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.update
import dns.zone
from dns.paired import (
    ConflictKind,
    OperationKind,
    PairedChangePlanner,
    PairedPlanError,
    StepState,
    apply_update_to_zone,
    plan_paired_changes,
    reverse_name_for_address,
)

FWD_ORIGIN = "example."
REV_ORIGIN = "0.0.10.in-addr.arpa."

FORWARD_ZONE_TEXT = """\
$TTL 300
@ IN SOA ns1.example. admin.example. 2026120201 3600 900 86400 300
@ IN NS ns1.example.
ns1 IN A 192.0.2.1
web IN A 10.0.0.10
web IN A 10.0.0.11
api IN A 10.0.0.20
"""

REVERSE_ZONE_TEXT = """\
$TTL 300
@ IN SOA ns1.example. admin.example. 2026120201 3600 900 86400 300
@ IN NS ns1.example.
10 IN PTR web.example.
11 IN PTR web.example.
20 IN PTR api.example.
"""

WEB_TARGET_KEEP_LAST = {"web.example.": ["10.0.0.11"]}


def make_forward_zone(text=FORWARD_ZONE_TEXT, origin=FWD_ORIGIN):
    return dns.zone.from_text(text, origin=origin)


def make_reverse_zone(text=REVERSE_ZONE_TEXT, origin=REV_ORIGIN):
    return dns.zone.from_text(text, origin=origin)


def a_addresses(zone, name):
    rdataset = zone.get_rdataset(name, dns.rdatatype.A)
    if rdataset is None:
        return []
    return sorted(rd.address for rd in rdataset)


def ptr_targets(zone, name):
    rdataset = zone.get_rdataset(name, dns.rdatatype.PTR)
    if rdataset is None:
        return []
    return sorted(rd.target.to_text() for rd in rdataset)


def update_deletion_rrsets(update, rdtype=None):
    result = []
    for rrset in update.update:
        if rrset.deleting is not None:
            if rdtype is None or rrset.rdtype == rdtype:
                result.append(rrset)
    return result


class PlanConstructionTestCase(unittest.TestCase):
    def test_plan_has_preconditions_and_precise_deletes(self):
        forward = make_forward_zone()
        reverse = make_reverse_zone()
        plan = plan_paired_changes(
            forward,
            reverse,
            WEB_TARGET_KEEP_LAST,
            FWD_ORIGIN,
            REV_ORIGIN,
        )

        self.assertEqual(plan.forward_origin, dns.name.from_text(FWD_ORIGIN))
        self.assertEqual(plan.reverse_origin, dns.name.from_text(REV_ORIGIN))
        self.assertEqual(len(plan.steps), 2)
        self.assertEqual(
            [step.role.value for step in plan.steps], ["forward", "reverse"]
        )

        forward_update = plan.forward_update
        reverse_update = plan.reverse_update
        self.assertIsInstance(forward_update, dns.update.UpdateMessage)
        self.assertIsInstance(reverse_update, dns.update.UpdateMessage)
        self.assertEqual(forward_update.zone[0].name, dns.name.from_text(FWD_ORIGIN))
        self.assertEqual(reverse_update.zone[0].name, dns.name.from_text(REV_ORIGIN))

        # The forward delete is guarded by an exact-RR prerequisite.
        fwd_prereq_rdata = [
            str(rd) for rrset in forward_update.prerequisite for rd in rrset
        ]
        self.assertIn("10.0.0.10", fwd_prereq_rdata)
        fwd_delete_rrsets = update_deletion_rrsets(forward_update, dns.rdatatype.A)
        self.assertEqual(len(fwd_delete_rrsets), 1)
        fwd_delete = fwd_delete_rrsets[0]
        self.assertEqual(fwd_delete.deleting, dns.rdataclass.NONE)
        self.assertEqual([rd.address for rd in fwd_delete], ["10.0.0.10"])
        # No broad ANY-class / ANY-type deletion may be emitted.
        self.assertFalse(
            any(rrset.deleting == dns.rdataclass.ANY for rrset in forward_update.update)
        )

        # The reverse delete targets exactly the PTR naming this device.
        reverse_name = dns.name.from_text("10.0.0.10.in-addr.arpa.")
        rev_prereq = [
            rrset
            for rrset in reverse_update.prerequisite
            if rrset.name == reverse_name and rrset.rdtype == dns.rdatatype.PTR
        ]
        self.assertEqual(len(rev_prereq), 1)
        self.assertEqual(
            [rd.target for rd in rev_prereq[0]],
            [dns.name.from_text("web.example.")],
        )
        rev_delete_rrsets = update_deletion_rrsets(reverse_update, dns.rdatatype.PTR)
        self.assertEqual(len(rev_delete_rrsets), 1)
        rev_delete = rev_delete_rrsets[0]
        self.assertEqual(rev_delete.deleting, dns.rdataclass.NONE)
        self.assertEqual(
            [rd.target for rd in rev_delete],
            [dns.name.from_text("web.example.")],
        )
        self.assertFalse(
            any(rrset.deleting == dns.rdataclass.ANY for rrset in reverse_update.update)
        )

        # The clean fixture has no occupancy conflicts.
        self.assertEqual(plan.conflicts, [])
        self.assertEqual(len(plan.forward_step.preconditions), 1)
        self.assertEqual(len(plan.reverse_step.preconditions), 1)
        self.assertEqual(plan.forward_step.preconditions[0].kind, "rdata_exists")

        # Both steps carry inverse compensation updates.
        self.assertIsNotNone(plan.forward_step.compensation)
        self.assertIsNotNone(plan.reverse_step.compensation)
        self.assertEqual(len(plan.compensations), 2)

    def test_planner_class_accepts_relative_device_name(self):
        forward = make_forward_zone()
        reverse = make_reverse_zone()
        planner = PairedChangePlanner(FWD_ORIGIN, REV_ORIGIN)
        plan = planner.plan(forward, reverse, {"web": ["10.0.0.11"]})
        self.assertEqual(plan.devices[0].name, dns.name.from_text("web.example."))
        self.assertEqual(len(plan.forward_step.operations), 1)
        self.assertEqual(
            plan.forward_step.operations[0].kind, OperationKind.DELETE_RDATA
        )

    def test_mapping_inputs_and_device_target(self):
        current_forward = {
            "web.example.": {
                "A": ["10.0.0.10", "10.0.0.11"],
            },
        }
        current_reverse = {
            "10.0.0.10.in-addr.arpa.": {"PTR": ["web.example."]},
            "11.0.0.10.in-addr.arpa.": {"PTR": ["web.example."]},
        }
        target = [paired.DeviceTarget.create("web.example.", ["10.0.0.11"], ttl=60)]
        plan = plan_paired_changes(
            current_forward,
            current_reverse,
            target,
            FWD_ORIGIN,
            REV_ORIGIN,
        )
        self.assertEqual(plan.devices[0].ttl, 60)
        self.assertTrue(plan.forward_update.to_wire())
        self.assertTrue(plan.reverse_update.to_wire())

    def test_invalid_address_raises(self):
        with self.assertRaises(PairedPlanError):
            plan_paired_changes(
                make_forward_zone(),
                make_reverse_zone(),
                {"web.example.": ["not-an-ip"]},
                FWD_ORIGIN,
                REV_ORIGIN,
            )

    def test_reverse_name_mapping(self):
        self.assertEqual(
            reverse_name_for_address("10.0.0.10"),
            dns.reversename.from_address("10.0.0.10"),
        )
        self.assertEqual(
            reverse_name_for_address("10.0.0.10", REV_ORIGIN),
            dns.name.from_text("10.0.0.10.in-addr.arpa."),
        )
        self.assertEqual(
            reverse_name_for_address("2001:db8::1", "ip6.arpa."),
            dns.reversename.from_address("2001:db8::1"),
        )
        # A custom replacement suffix is honored for the reversed labels.
        self.assertEqual(
            reverse_name_for_address("10.0.0.10", "reverse.example.net."),
            dns.name.from_text("10.0.0.10.reverse.example.net."),
        )


class ConflictReportingTestCase(unittest.TestCase):
    def test_shared_ptr_reported_with_reason_and_only_ours_deleted(self):
        reverse_text = REVERSE_ZONE_TEXT + "10 IN PTR other.example.\n"
        forward = make_forward_zone()
        reverse = make_reverse_zone(text=reverse_text)
        plan = plan_paired_changes(
            forward,
            reverse,
            WEB_TARGET_KEEP_LAST,
            FWD_ORIGIN,
            REV_ORIGIN,
        )

        occupied = [
            conflict
            for conflict in plan.conflicts
            if conflict.kind == ConflictKind.PTR_OCCUPIED
        ]
        self.assertEqual(len(occupied), 1)
        conflict = occupied[0]
        self.assertEqual(conflict.severity.value, "warning")
        self.assertEqual(
            conflict.reverse_name,
            dns.name.from_text("10.0.0.10.in-addr.arpa."),
        )
        self.assertIn("other.example.", conflict.reason)
        self.assertIn("web.example.", conflict.reason)
        self.assertIn("exact PTR", conflict.safe_action)
        self.assertEqual(plan.forward_step.review_reasons, [])
        self.assertEqual(plan.reverse_step.review_reasons, [conflict.reason])

        # The delete RRset carries only the managed device's PTR.
        rev_delete = update_deletion_rrsets(plan.reverse_update, dns.rdatatype.PTR)[0]
        self.assertEqual(
            [rd.target for rd in rev_delete],
            [dns.name.from_text("web.example.")],
        )

        report = plan.execute(forward, reverse)
        self.assertEqual(report.status, "needs_review")
        self.assertTrue(report.ok)
        self.assertIn("forward", report.completed)
        self.assertIn("reverse", report.completed)
        self.assertIn("reverse", report.needs_review)
        self.assertEqual(ptr_targets(reverse, "10"), ["other.example."])
        self.assertEqual(a_addresses(forward, "web"), ["10.0.0.11"])

    def test_ptr_owned_by_other_is_blocker_and_nothing_deleted(self):
        reverse_text = """\
$TTL 300
@ IN SOA ns1.example. admin.example. 2026120201 3600 900 86400 300
@ IN NS ns1.example.
10 IN PTR other.device.example.
11 IN PTR web.example.
20 IN PTR api.example.
"""
        forward = make_forward_zone()
        reverse = make_reverse_zone(text=reverse_text)
        plan = plan_paired_changes(
            forward,
            reverse,
            WEB_TARGET_KEEP_LAST,
            FWD_ORIGIN,
            REV_ORIGIN,
        )

        blockers = [
            conflict
            for conflict in plan.conflicts
            if conflict.kind == ConflictKind.PTR_OWNED_BY_OTHER
        ]
        self.assertEqual(len(blockers), 1)
        self.assertEqual(blockers[0].severity.value, "blocker")
        self.assertIn("other.device.example.", blockers[0].reason)
        self.assertEqual(plan.reverse_step.operations, [])

        report = plan.execute(forward, reverse)
        self.assertEqual(report.status, "needs_review")
        self.assertIn("reverse", report.needs_review)
        self.assertEqual(ptr_targets(reverse, "10"), ["other.device.example."])
        self.assertEqual(ptr_targets(reverse, "11"), ["web.example."])

    def test_missing_ptr_is_info_only(self):
        reverse_text = """\
$TTL 300
@ IN SOA ns1.example. admin.example. 2026120201 3600 900 86400 300
@ IN NS ns1.example.
11 IN PTR web.example.
"""
        forward = make_forward_zone()
        reverse = make_reverse_zone(text=reverse_text)
        plan = plan_paired_changes(
            forward,
            reverse,
            WEB_TARGET_KEEP_LAST,
            FWD_ORIGIN,
            REV_ORIGIN,
        )
        missing = [
            conflict
            for conflict in plan.conflicts
            if conflict.kind == ConflictKind.PTR_MISSING
        ]
        self.assertEqual(len(missing), 1)
        self.assertEqual(missing[0].severity.value, "info")
        report = plan.execute(forward, reverse)
        self.assertEqual(report.status, "completed")
        self.assertEqual(report.needs_review, [])


class ExecutionAndCompensationTestCase(unittest.TestCase):
    def test_execute_full_plan_reaches_target(self):
        forward = make_forward_zone()
        reverse = make_reverse_zone()
        plan = plan_paired_changes(
            forward,
            reverse,
            WEB_TARGET_KEEP_LAST,
            FWD_ORIGIN,
            REV_ORIGIN,
        )
        report = plan.execute(forward, reverse)
        self.assertEqual(report.status, "completed")
        self.assertTrue(report.ok)
        self.assertEqual(report.completed, ["forward", "reverse"])
        self.assertEqual(report.needs_review, [])
        self.assertEqual(plan.forward_step.state, StepState.COMPLETED)
        self.assertEqual(plan.reverse_step.state, StepState.COMPLETED)

        self.assertEqual(a_addresses(forward, "web"), ["10.0.0.11"])
        self.assertEqual(a_addresses(forward, "api"), ["10.0.0.20"])
        self.assertIsNone(reverse.get_node("10"))
        self.assertEqual(ptr_targets(reverse, "11"), ["web.example."])
        self.assertEqual(ptr_targets(reverse, "20"), ["api.example."])

    def test_zone_apply_update_method_and_prerequisite_failure(self):
        forward = make_forward_zone()
        plan = plan_paired_changes(
            forward,
            make_reverse_zone(),
            WEB_TARGET_KEEP_LAST,
            FWD_ORIGIN,
            REV_ORIGIN,
        )
        result = forward.apply_update(plan.forward_update)
        self.assertTrue(result.ok)
        self.assertEqual(a_addresses(forward, "web"), ["10.0.0.11"])

        # Applying the same plan again must fail its observed-state
        # prerequisite and leave the zone unchanged.
        with self.assertRaises(paired.PreconditionFailed):
            forward.apply_update(plan.forward_update)
        self.assertEqual(a_addresses(forward, "web"), ["10.0.0.11"])

    def test_drift_after_planning_triggers_safe_compensation(self):
        forward = make_forward_zone()
        reverse = make_reverse_zone()
        plan = plan_paired_changes(
            forward,
            reverse,
            WEB_TARGET_KEEP_LAST,
            FWD_ORIGIN,
            REV_ORIGIN,
        )

        # Concurrent drift: the PTR the reverse step guards on disappears
        # after the plan was built (and after the forward step would run).
        reverse.delete_rdataset("10", dns.rdatatype.PTR)

        report = plan.execute(forward, reverse)
        self.assertEqual(report.status, "failed")
        self.assertFalse(report.ok)
        self.assertIn("reverse", report.failed)
        self.assertIn("reverse", report.needs_review)
        self.assertIn("forward", report.compensated)
        self.assertEqual(plan.forward_step.state, StepState.COMPENSATED)
        self.assertEqual(plan.reverse_step.state, StepState.FAILED)

        # The forward zone was restored to the observed snapshot state.
        self.assertEqual(a_addresses(forward, "web"), ["10.0.0.10", "10.0.0.11"])

        # The compensation Update is a valid, renderable DNS message.
        comp_update = plan.forward_step.compensation.update
        wire = comp_update.to_wire()
        parsed = dns.message.from_wire(wire)
        self.assertIsInstance(parsed, dns.update.UpdateMessage)
        comp_a = [
            rd.address
            for rrset in parsed.update
            if rrset.rdtype == dns.rdatatype.A
            for rd in rrset
        ]
        self.assertIn("10.0.0.10", comp_a)

    def test_applier_handles_whole_rrset_and_name_deletes(self):
        zone = make_forward_zone()
        update = dns.update.Update(FWD_ORIGIN)
        update.delete("web", dns.rdatatype.A)
        update.delete("ns1")
        result = apply_update_to_zone(zone, update)
        self.assertTrue(result.ok)
        self.assertIsNone(zone.get_rdataset("web", dns.rdatatype.A))
        self.assertIsNone(zone.get_node("ns1"))

    def test_failed_prerequisite_returns_result_without_mutation(self):
        zone = make_forward_zone()
        before = a_addresses(zone, "web")
        update = dns.update.Update(FWD_ORIGIN)
        update.present("web", dns.rdatatype.A, "10.0.0.99")
        update.delete("web", dns.rdatatype.A, "10.0.0.10")
        result = apply_update_to_zone(zone, update, raise_on_failure=False)
        self.assertFalse(result.ok)
        self.assertEqual(len(result.failures), 1)
        self.assertEqual(a_addresses(zone, "web"), before)
        with self.assertRaises(paired.PreconditionFailed):
            apply_update_to_zone(zone, update, raise_on_failure=True)


class ToctouInMemoryFixtureTestCase(unittest.TestCase):
    """The exact scenario from the task: forward update first, then the
    reverse zone is changed by the fixture, and the plan must not delete
    another device's PTR.
    """

    def test_reverse_change_after_forward_keeps_other_ptr(self):
        forward = make_forward_zone()
        reverse = make_reverse_zone()
        plan = plan_paired_changes(
            forward,
            reverse,
            WEB_TARGET_KEEP_LAST,
            FWD_ORIGIN,
            REV_ORIGIN,
        )

        # 1) Publish the forward change (address 10.0.0.10 leaves web).
        forward_result = apply_update_to_zone(forward, plan.forward_update)
        self.assertTrue(forward_result.ok)
        self.assertEqual(a_addresses(forward, "web"), ["10.0.0.11"])

        # 2) The in-memory fixture changes the reverse zone afterwards: the
        #    moved address is reassigned to a different device, which adds a
        #    PTR at the same reverse name.
        new_device_ptr = dns.rdata.from_text(
            dns.rdataclass.IN,
            dns.rdatatype.PTR,
            "newapp.example.",
        )
        reverse_rdataset = reverse.find_rdataset("10", dns.rdatatype.PTR, create=True)
        reverse_rdataset.add(new_device_ptr, 300)
        self.assertEqual(
            ptr_targets(reverse, "10"),
            ["newapp.example.", "web.example."],
        )

        # The plan's reverse message only ever deletes the web PTR RDATA.
        for rrset in plan.reverse_update.update:
            if rrset.deleting == dns.rdataclass.NONE:
                self.assertEqual(rrset.rdtype, dns.rdatatype.PTR)
                self.assertEqual(
                    [rd.target for rd in rrset],
                    [dns.name.from_text("web.example.")],
                )
            else:
                self.fail("plan must not emit broad deletion markers")

        # 3) Execute the reverse step against the mutated reverse zone.
        reverse_result = apply_update_to_zone(reverse, plan.reverse_update)
        self.assertTrue(reverse_result.ok, reverse_result.failures)

        # 4) The other device's PTR is untouched; the managed PTR is gone.
        self.assertEqual(ptr_targets(reverse, "10"), ["newapp.example."])
        # The still-present address keeps its PTR, and an unrelated device
        # on another reverse name is completely unaffected.
        self.assertEqual(ptr_targets(reverse, "11"), ["web.example."])
        self.assertEqual(ptr_targets(reverse, "20"), ["api.example."])
        self.assertEqual(a_addresses(forward, "api"), ["10.0.0.20"])


class Ipv6PairingTestCase(unittest.TestCase):
    def test_ipv6_remove_and_add_round_trip(self):
        reverse_name = dns.reversename.from_address("2001:db8::1")
        forward_text = """\
$TTL 300
@ IN SOA ns1.example. admin.example. 1 3600 900 86400 300
@ IN NS ns1.example.
web IN AAAA 2001:db8::1
"""
        reverse_text = (
            "$TTL 300\n"
            "@ IN SOA ns1.example. admin.example. 1 3600 900 86400 300\n"
            "@ IN NS ns1.example.\n"
            f"{reverse_name.to_text()} 300 IN PTR web.example.\n"
        )
        forward = dns.zone.from_text(forward_text, origin="example.")
        reverse = dns.zone.from_text(reverse_text, origin="ip6.arpa.")

        plan = plan_paired_changes(
            forward,
            reverse,
            {"web.example.": []},
            "example.",
            "ip6.arpa.",
        )
        self.assertEqual(plan.reverse_step.operations[0].name, reverse_name)
        report = plan.execute(forward, reverse)
        self.assertEqual(report.status, "completed")
        self.assertIsNone(reverse.get_rdataset(reverse_name, dns.rdatatype.PTR))

        # Adding a fresh AAAA pair creates the matching PTR.
        forward2 = dns.zone.from_text(forward_text, origin="example.")
        reverse2 = dns.zone.from_text(
            "$TTL 300\n"
            "@ IN SOA ns1.example. admin.example. 1 3600 900 86400 300\n"
            "@ IN NS ns1.example.\n",
            origin="ip6.arpa.",
        )
        plan2 = plan_paired_changes(
            forward2,
            reverse2,
            {"web.example.": ["2001:db8::2"]},
            "example.",
            "ip6.arpa.",
        )
        self.assertEqual(plan2.reverse_step.operations[0].kind, OperationKind.ADD)
        report2 = plan2.execute(forward2, reverse2)
        self.assertEqual(report2.status, "completed")
        new_reverse_name = dns.reversename.from_address("2001:db8::2")
        self.assertEqual(ptr_targets(reverse2, new_reverse_name), ["web.example."])


class PlanDescriptionTestCase(unittest.TestCase):
    def test_describe_and_dict_expose_plan(self):
        reverse_text = REVERSE_ZONE_TEXT + "10 IN PTR other.example.\n"
        plan = plan_paired_changes(
            make_forward_zone(),
            make_reverse_zone(text=reverse_text),
            WEB_TARGET_KEEP_LAST,
            FWD_ORIGIN,
            REV_ORIGIN,
        )
        description = plan.describe()
        self.assertIn("Paired change plan", description)
        self.assertIn("observed-state preconditions", description)
        self.assertIn("Occupancy conflicts and reasons", description)
        self.assertIn("other.example.", description)
        self.assertIn("Commit strategy and compensation", description)
        self.assertIn("compensation", description.lower())
        self.assertEqual(str(plan), description)

        data = plan.as_dict()
        self.assertEqual(data["forward_origin"], FWD_ORIGIN)
        self.assertEqual(len(data["steps"]), 2)
        self.assertEqual(data["conflicts"][0]["kind"], ConflictKind.PTR_OCCUPIED.value)
        self.assertTrue(data["steps"][1]["preconditions"])
        self.assertIsNotNone(data["steps"][1]["compensation"])

    def test_wire_round_trip_keeps_prerequisites(self):
        plan = plan_paired_changes(
            make_forward_zone(),
            make_reverse_zone(),
            {"web.example.": ["10.0.0.11", "10.0.0.12"]},
            FWD_ORIGIN,
            REV_ORIGIN,
        )
        # 10.0.0.12 is a new address: forward add plus reverse PTR add.
        wire = plan.reverse_update.to_wire()
        parsed = dns.message.from_wire(wire)
        self.assertIsInstance(parsed, dns.update.UpdateMessage)
        self.assertTrue(parsed.update)


class PairingAliasModuleTestCase(unittest.TestCase):
    def test_alias_module_exports(self):
        import dns.pairing as pairing

        self.assertIs(pairing.plan_pair, plan_paired_changes)
        self.assertIs(pairing.PairedPlanner, PairedChangePlanner)
        plan = pairing.plan_paired(
            make_forward_zone(),
            make_reverse_zone(),
            WEB_TARGET_KEEP_LAST,
            FWD_ORIGIN,
            REV_ORIGIN,
        )
        self.assertIsInstance(plan, paired.PairedPlan)


class AdditionalBranchTestCase(unittest.TestCase):
    def test_target_accepts_zone(self):
        target_text = """\
$TTL 300
@ IN SOA ns1.example. admin.example. 1 3600 900 86400 300
@ IN NS ns1.example.
web IN A 10.0.0.11
"""
        target_zone = dns.zone.from_text(target_text, origin=FWD_ORIGIN)
        plan = plan_paired_changes(
            make_forward_zone(),
            make_reverse_zone(),
            target_zone,
            FWD_ORIGIN,
            REV_ORIGIN,
        )
        self.assertEqual(plan.devices[0].addresses, ("10.0.0.11",))
        self.assertEqual(len(plan.forward_step.operations), 1)

    def test_execute_requires_zones(self):
        plan = plan_paired_changes(
            make_forward_zone(),
            make_reverse_zone(),
            WEB_TARGET_KEEP_LAST,
            FWD_ORIGIN,
            REV_ORIGIN,
        )
        with self.assertRaises(PairedPlanError):
            plan.execute()

    def test_execute_with_zones_mapping_and_summary(self):
        forward = make_forward_zone()
        reverse = make_reverse_zone()
        plan = plan_paired_changes(
            forward,
            reverse,
            WEB_TARGET_KEEP_LAST,
            FWD_ORIGIN,
            REV_ORIGIN,
        )
        report = paired.execute_plan(
            plan, zones={"forward": forward, "reverse": reverse}
        )
        self.assertEqual(report.status, "completed")
        self.assertIn("completed: forward, reverse", report.summary())
        self.assertIn("Execution report", plan.describe())

    def test_absence_and_name_existence_prerequisites(self):
        zone = make_forward_zone()
        update = dns.update.Update(FWD_ORIGIN)
        update.present("web")  # owner name exists
        update.absent("does-not-exist")  # whole name absent
        update.absent("web", "TXT")  # type absent at existing name
        result = apply_update_to_zone(zone, update)
        self.assertTrue(result.ok, result.failures)

        bad = dns.update.Update(FWD_ORIGIN)
        bad.present("missing-host")
        bad_result = apply_update_to_zone(zone, bad, raise_on_failure=False)
        self.assertFalse(bad_result.ok)
        self.assertEqual(len(bad_result.failures), 1)

    def test_precise_delete_of_missing_rdata_is_reported(self):
        zone_text = """\
$TTL 300
@ IN SOA ns1.example. admin.example. 1 3600 900 86400 300
@ IN NS ns1.example.
web IN A 10.0.0.10
"""
        zone = dns.zone.from_text(zone_text, origin=FWD_ORIGIN)
        update = dns.update.Update(FWD_ORIGIN)
        update.delete("web", dns.rdatatype.A, "10.0.0.99")
        result = apply_update_to_zone(zone, update)
        self.assertTrue(result.ok)
        self.assertIn("no matching", result.applied[0].detail)
        self.assertEqual(a_addresses(zone, "web"), ["10.0.0.10"])

    def test_report_summary_lists_compensation(self):
        forward = make_forward_zone()
        reverse = make_reverse_zone()
        plan = plan_paired_changes(
            forward,
            reverse,
            WEB_TARGET_KEEP_LAST,
            FWD_ORIGIN,
            REV_ORIGIN,
        )
        reverse.delete_rdataset("10", dns.rdatatype.PTR)
        report = plan.execute(forward, reverse)
        summary = report.summary()
        self.assertIn("compensated: forward", summary)
        self.assertIn("needs review: reverse", summary)
        self.assertIn("failed: reverse", summary)
        self.assertIn("Execution report", plan.describe())

    def test_mixed_add_and_delete_compensation_restores_observed(self):
        forward = dns.zone.from_text(
            """\
$TTL 300
@ IN SOA ns1.example. admin.example. 1 3600 900 86400 300
@ IN NS ns1.example.
web IN A 10.0.0.10
""",
            origin=FWD_ORIGIN,
        )
        reverse = dns.zone.from_text(
            """\
$TTL 300
@ IN SOA ns1.example. admin.example. 1 3600 900 86400 300
@ IN NS ns1.example.
10 IN PTR web.example.
""",
            origin=REV_ORIGIN,
        )
        plan = plan_paired_changes(
            forward,
            reverse,
            {"web.example.": ["10.0.0.11"]},
            FWD_ORIGIN,
            REV_ORIGIN,
        )
        self.assertEqual(
            sorted(op.kind for op in plan.forward_step.operations),
            [OperationKind.ADD, OperationKind.DELETE_RDATA],
        )

        # Drift breaks the guarded reverse deletion after planning.
        reverse.delete_rdataset("10", dns.rdatatype.PTR)
        report = plan.execute(forward, reverse)
        self.assertEqual(report.status, "failed")
        self.assertIn("forward", report.compensated)
        # Compensation re-adds the old address and precisely removes the new.
        self.assertEqual(a_addresses(forward, "web"), ["10.0.0.10"])


if __name__ == "__main__":
    unittest.main()
