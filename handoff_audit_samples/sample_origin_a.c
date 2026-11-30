/* Generated handoff translation unit.
 * sample_origin_a.c and sample_origin_b.c are byte-identical; only the
 * caller-provided macro expansion source differs between the two audits.
 */
int handoff(int ctx);

int route(int ctx)
{
    if (LEGACY_AUTH_OK) {
        return handoff(ctx);
    }
    return -1;
}

