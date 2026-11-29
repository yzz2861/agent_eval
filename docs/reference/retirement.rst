Rule Retirement
===============

The retirement module builds an explicit dependency graph from a
:class:`~sigma.collection.SigmaCollection`, optional processing pipelines, and caller supplied
associations. It separates direct references, references exposed by pipeline transformations, and
references that cannot be resolved to a rule in the collection.
``related`` entries with type ``obsolete``, ``renamed``, or ``similar`` are retained as
informational edges but do not count as runtime consumers during replacement validation.

.. code-block:: python

   from sigma.retirement import RuleDependencyIndex, RuleReplacement

   index = RuleDependencyIndex.from_collection(collection, pipelines=[pipeline])
   plan = index.plan_retirement(
       [old_rule_id],
       replacements=[RuleReplacement(old_rule_id, replacement_id)],
   )

   if plan.can_execute:
       for batch in plan.batches:
           retire(batch.rule_ids)
   else:
       for blocker in plan.blockers:
           report(blocker.code, blocker.chain)

Edges point from the dependent rule to the rule it consumes. Batches are ordered so that rules
that depend on a retired rule are removed before the dependency. A replacement can declare an
exact set of covered dependents with ``covers``, and can carry an ``effective_on`` date. Duplicate
IDs, dependency cycles, incomplete replacement coverage, and ineffective replacements are returned
as blockers with a minimal dependency chain. External references are preserved on the index and
are included in the plan; pass ``strict_external=True`` to turn them into blockers.

.. autoclass:: sigma.retirement.RuleDependencyIndex
   :members:

.. autoclass:: sigma.retirement.RuleDependency
   :members:

.. autoclass:: sigma.retirement.RuleAssociation
   :members:

.. autoclass:: sigma.retirement.RuleReplacement
   :members:

.. autoclass:: sigma.retirement.RetirementPlan
   :members:

.. autoclass:: sigma.retirement.RetirementBatch
   :members:

.. autoclass:: sigma.retirement.RetirementBlocker
   :members:

.. autoclass:: sigma.retirement.DependencyKind
   :members:

.. autoclass:: sigma.retirement.DependencyOrigin
   :members:

.. autoclass:: sigma.retirement.BlockerCode
   :members:

.. autofunction:: sigma.retirement.build_dependency_index

.. autofunction:: sigma.retirement.plan_retirement
