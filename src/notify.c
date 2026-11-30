/* keepalived-style control scripts: invoked on role transitions (and after a
 * synced file is applied) with TYPE/STATE/ROLE/... exported in the environment.
 * The work is posted to the maintenance worker and the script is forked
 * fire-and-forget, so it never stalls the main loop or shutdown. */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ha-dhcpc/config.h"
#include "ha-dhcpc/log.h"
#include "internal.h"

typedef struct {
    char script[HADC_PATH_MAX];
    char arg1[64];
    char arg2[HADC_PATH_MAX];
    char type[16];
    char state[16];
    char old_state[16];
    char role[16];
    char old_role[16];
    char self[HADC_NODE_ID_MAX];
    char master[HADC_NODE_ID_MAX];
    char interface[HADC_IFNAME_MAX];
    char reason[48];
    char sync_path[HADC_PATH_MAX];
    char priority[16];
} notify_req_t;

static const char *state_for(hadc_role_t role)
{
    switch (role) {
    case HADC_ROLE_MASTER:
        return "MASTER";
    case HADC_ROLE_PROMOTING:
        return "BACKUP"; /* not active until promotion_finalize announces it */
    case HADC_ROLE_SLAVE:
    case HADC_ROLE_DEMOTING:
        return "BACKUP";
    case HADC_ROLE_UNKNOWN:
    default:
        return "FAULT";
    }
}

static void run_notify(void *arg)
{
    notify_req_t *r = arg;
    char env_type[64], env_state[64], env_old_state[64], env_role[64];
    char env_old_role[64], env_self[64], env_master[64], env_if[64];
    char env_reason[80], env_sync[HADC_PATH_MAX + 16], env_prio[48];
    char *envp[13];
    char *argv[4];
    int i = 0;

    if (!r->script[0]) {
        free(r);
        return;
    }
#define SETENV_BUF(buf, key, val) \
    do { snprintf(buf, sizeof(buf), "%s=%s", key, val); envp[i++] = buf; } while (0)
    envp[i++] = (char *)"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    SETENV_BUF(env_type, "TYPE", r->type);
    SETENV_BUF(env_state, "STATE", r->state);
    SETENV_BUF(env_old_state, "OLD_STATE", r->old_state);
    SETENV_BUF(env_role, "ROLE", r->role);
    SETENV_BUF(env_old_role, "OLD_ROLE", r->old_role);
    SETENV_BUF(env_self, "SELF", r->self);
    SETENV_BUF(env_master, "MASTER", r->master);
    SETENV_BUF(env_if, "INTERFACE", r->interface);
    SETENV_BUF(env_reason, "REASON", r->reason);
    SETENV_BUF(env_sync, "SYNC_PATH", r->sync_path);
    SETENV_BUF(env_prio, "PRIORITY", r->priority);
    envp[i] = NULL;
#undef SETENV_BUF

    argv[0] = r->script;
    argv[1] = r->arg1;
    argv[2] = r->arg2;
    argv[3] = NULL;
    pid_t pid = fork();
    if (pid == 0) {
        execve(r->script, argv, envp);
        _exit(127);
    }
    if (pid < 0)
        hadc_warn("notify: fork %s failed: %s", r->script, strerror(errno));
    /* Fire-and-forget: a slow script must not block the maintenance worker or
     * hang shutdown while it drains queued tasks. */
    (void)pid;
    free(r);
}

static notify_req_t *notify_new(const hadc_ctx_t *ctx, const char *script)
{
    if (!script || !script[0])
        return NULL;
    notify_req_t *r = calloc(1, sizeof(*r));
    if (!r)
        return NULL;
    snprintf(r->script, sizeof(r->script), "%s", script);
    snprintf(r->self, sizeof(r->self), "%s", ctx->conf.self);
    snprintf(r->master, sizeof(r->master), "%s", ctx->conf.designated_master);
    snprintf(r->interface, sizeof(r->interface), "%s", ctx->conf.interface);
    snprintf(r->priority, sizeof(r->priority), "%d", ctx->conf.priority);
    snprintf(r->type, sizeof(r->type), "HA");
    return r;
}

static void notify_post(notify_req_t *r)
{
    if (!r)
        return;
    if (hadc_maint_post_fn(run_notify, r) != 0)
        free(r);
}

void hadc_notify_role(hadc_ctx_t *ctx, hadc_role_t old_role, hadc_role_t new_role,
                      const char *reason)
{
    if (!ctx)
        return;
    const char *state = state_for(new_role);
    const char *old_state = state_for(old_role);
    notify_req_t *r = notify_new(ctx, ctx->conf.notify.generic);
    if (r) {
        snprintf(r->arg1, sizeof(r->arg1), "%s", state);
        snprintf(r->arg2, sizeof(r->arg2), "%s", old_state);
        snprintf(r->state, sizeof(r->state), "%s", state);
        snprintf(r->old_state, sizeof(r->old_state), "%s", old_state);
        snprintf(r->role, sizeof(r->role), "%s", hadc_role_name(new_role));
        snprintf(r->old_role, sizeof(r->old_role), "%s", hadc_role_name(old_role));
        snprintf(r->reason, sizeof(r->reason), "%s", reason ? reason : "role-change");
        notify_post(r);
    }
    const char *per_state = !strcmp(state, "MASTER") ? ctx->conf.notify.master :
                            !strcmp(state, "BACKUP") ? ctx->conf.notify.backup :
                            !strcmp(state, "STOP") ? ctx->conf.notify.stop :
                            ctx->conf.notify.fault;
    r = notify_new(ctx, per_state);
    if (r) {
        snprintf(r->arg1, sizeof(r->arg1), "%s", state);
        snprintf(r->arg2, sizeof(r->arg2), "%s", old_state);
        snprintf(r->state, sizeof(r->state), "%s", state);
        snprintf(r->old_state, sizeof(r->old_state), "%s", old_state);
        snprintf(r->role, sizeof(r->role), "%s", hadc_role_name(new_role));
        snprintf(r->old_role, sizeof(r->old_role), "%s", hadc_role_name(old_role));
        snprintf(r->reason, sizeof(r->reason), "%s", reason ? reason : "role-change");
        notify_post(r);
    }
}

void hadc_notify_stop(hadc_ctx_t *ctx)
{
    if (!ctx)
        return;
    const char *per_state = ctx->conf.notify.stop[0] ? ctx->conf.notify.stop
                                                    : ctx->conf.notify.generic;
    notify_req_t *r = notify_new(ctx, per_state);
    if (!r)
        return;
    snprintf(r->arg1, sizeof(r->arg1), "STOP");
    snprintf(r->state, sizeof(r->state), "STOP");
    snprintf(r->old_state, sizeof(r->old_state), "%s", state_for(ctx->role));
    snprintf(r->role, sizeof(r->role), "stop");
    snprintf(r->old_role, sizeof(r->old_role), "%s", hadc_role_name(ctx->role));
    snprintf(r->reason, sizeof(r->reason), "shutdown");
    notify_post(r);
}

void hadc_notify_sync(hadc_ctx_t *ctx, const char *path)
{
    if (!ctx || !path)
        return;
    notify_req_t *r = notify_new(ctx, ctx->conf.notify.generic);
    if (!r)
        return;
    snprintf(r->arg1, sizeof(r->arg1), "SYNC");
    snprintf(r->arg2, sizeof(r->arg2), "%s", path);
    snprintf(r->state, sizeof(r->state), "SYNC");
    snprintf(r->role, sizeof(r->role), "%s", hadc_role_name(ctx->role));
    snprintf(r->reason, sizeof(r->reason), "file-sync");
    snprintf(r->sync_path, sizeof(r->sync_path), "%s", path);
    notify_post(r);
}
