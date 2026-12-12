from migen.fhdl.structure import Cat, If, Mux, Signal
from migen.fhdl.module import Module


STATUS_OK = 0
STATUS_DIVIDE_BY_ZERO = 1


class _PipelineStage:
    def __init__(self, index, width, id_width):
        self.valid = Signal(name_override="batch_stage_{}_valid".format(index))
        self.canceled = Signal(name_override="batch_stage_{}_canceled".format(index))
        self.div_zero = Signal(name_override="batch_stage_{}_div_zero".format(index))
        self.request_id = Signal(id_width,
                                name_override="batch_stage_{}_id".format(index))
        self.qr = Signal(2 * width,
                         name_override="batch_stage_{}_qr".format(index))
        self.divisor = Signal(width,
                              name_override="batch_stage_{}_divisor".format(index))
        self.difference = Signal(width + 1,
                                 name_override="batch_stage_{}_diff".format(index))


class BatchDivider(Module):
    """In-order, pipelined, unsigned batch divider.

    The datapath is a radix-2 restoring division pipeline with one bit
    processed per stage.  Different requests can occupy different stages,
    so a request can be accepted every clock cycle while each request uses
    ``width`` division steps.  Request identifiers and control flags travel
    with the request.  Responses leave the final stage in acceptance order.

    The response stream uses ready/valid handshakes.  When the receiver is
    not ready, the final stage and the whole pipeline are held.  Accepted
    requests therefore remain in the pipeline instead of being overwritten.

    A cancellation pulse marks the request matching ``cancel_id_i`` while it
    is still in the pipeline.  A canceled request is removed at the response
    stage without producing a response.  A cancellation for an identifier
    that has already been retired has no effect.

    Divisor zero is carried as a response status and produces zero quotient
    and remainder fields.  No hardware divider primitive is used.
    """

    def __init__(self, width=24, id_width=8, pipeline_depth=None):
        if width < 2:
            raise ValueError("width must be at least 2")
        if id_width < 1:
            raise ValueError("id_width must be at least 1")
        if pipeline_depth is None:
            pipeline_depth = width
        if pipeline_depth < 1:
            raise ValueError("pipeline_depth must be at least 1")

        self.width = width
        self.id_width = id_width
        self.pipeline_depth = pipeline_depth

        self.request_valid_i = Signal(name_override="request_valid_i")
        self.request_ready_o = Signal(name_override="request_ready_o")
        self.request_id_i = Signal(id_width, name_override="request_id_i")
        self.dividend_i = Signal(width, name_override="dividend_i")
        self.divisor_i = Signal(width, name_override="divisor_i")

        self.cancel_valid_i = Signal(name_override="cancel_valid_i")
        self.cancel_id_i = Signal(id_width, name_override="cancel_id_i")

        self.response_valid_o = Signal(name_override="response_valid_o")
        self.response_ready_i = Signal(name_override="response_ready_i")
        self.response_id_o = Signal(id_width, name_override="response_id_o")
        self.quotient_o = Signal(width, name_override="quotient_o")
        self.remainder_o = Signal(width, name_override="remainder_o")
        self.response_status_o = Signal(2, name_override="response_status_o")
        self.divide_by_zero_o = Signal(name_override="divide_by_zero_o")

        stages = [_PipelineStage(index, width, id_width)
                  for index in range(pipeline_depth + 1)]
        self.stages = stages
        head = stages[-1]

        cancel_match = [
            stage.valid & self.cancel_valid_i &
            (stage.request_id == self.cancel_id_i)
            for stage in stages
        ]
        head_cancel = head.valid & (
            head.canceled | cancel_match[-1]
        )
        output_stall = Signal(name_override="batch_output_stall")

        self.comb += [
            output_stall.eq(
                head.valid & ~head_cancel & ~self.response_ready_i
            ),
            self.request_ready_o.eq(~output_stall),
            self.response_valid_o.eq(head.valid & ~head_cancel),
            self.response_id_o.eq(head.request_id),
            self.quotient_o.eq(Mux(head.div_zero, 0,
                                    head.qr[:width])),
            self.remainder_o.eq(Mux(head.div_zero, 0,
                                     head.qr[width:])),
            self.response_status_o.eq(
                Mux(head.div_zero, STATUS_DIVIDE_BY_ZERO, STATUS_OK)
            ),
            self.divide_by_zero_o.eq(
                head.valid & head.div_zero & ~head_cancel
            ),
        ]

        for stage in stages:
            self.comb += stage.difference.eq(
                stage.qr[width - 1:] - stage.divisor
            )

        request_fire = self.request_valid_i & self.request_ready_o
        advance = []

        first = stages[0]
        advance.append(
            If(request_fire,
                [
                    first.valid.eq(1),
                    first.canceled.eq(
                        self.cancel_valid_i &
                        (self.cancel_id_i == self.request_id_i)
                    ),
                    first.div_zero.eq(self.divisor_i == 0),
                    first.request_id.eq(self.request_id_i),
                    first.qr.eq(self.dividend_i),
                    first.divisor.eq(self.divisor_i),
                ]
            ).Else(
                first.valid.eq(0)
            )
        )

        for index in range(pipeline_depth):
            source = stages[index]
            destination = stages[index + 1]
            next_qr = Mux(
                source.difference[width],
                Cat(0, source.qr[:2 * width - 1]),
                Cat(1, source.qr[:width - 1], source.difference[:width])
            )
            advance.extend([
                destination.valid.eq(source.valid),
                destination.canceled.eq(
                    source.canceled | cancel_match[index]
                ),
                destination.div_zero.eq(source.div_zero),
                destination.request_id.eq(source.request_id),
                destination.divisor.eq(source.divisor),
                destination.qr.eq(next_qr),
            ])

        hold_cancellation = []
        for index, stage in enumerate(stages):
            hold_cancellation.append(
                If(cancel_match[index], stage.canceled.eq(1))
            )

        self.sync += [
            If(~output_stall, advance),
            If(output_stall, hold_cancellation),
        ]

    def latency_cycles(self):
        """Number of clock edges from accepted request to final stage."""
        return self.pipeline_depth
