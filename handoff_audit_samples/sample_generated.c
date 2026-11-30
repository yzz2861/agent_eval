/* Generated translation unit exercising all three exit classifications. */
int handoff(int ctx);
int check_fresh(int ctx);

/* other_checks_satisfied: guard decided by non-target macros alone. */
int exit_by_config(int ctx)
{
    if (RETRY_LIMIT > 0) {
        return handoff(ctx);
    }
    return -1;
}

/* macro_participates: the retiring macro is part of the guard. */
int exit_by_legacy_auth(int ctx)
{
    if (LEGACY_AUTH_OK && RETRY_LIMIT > 0) {
        return handoff(ctx);
    }
    return -1;
}

/* undecidable: runtime call cannot be resolved from the limited source. */
int exit_by_runtime_check(int ctx)
{
    if (check_fresh(ctx)) {
        return handoff(ctx);
    }
    return -1;
}

