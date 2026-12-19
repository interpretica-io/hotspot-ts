/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Deployment: the build set of the run on the IUT agent
 *
 * harness/build-lab.sh builds the snooper from source/hotspotfd of
 * rdkcentral/hotspot with the lab driver, upstream and fixed, plain and
 * with AddressSanitizer, and records the commits it built (decision
 * D-11). The test checks every entry with tapi_fs on the IUT agent:
 * present, a regular file, executable where it must be, and not writable
 * by group or others: the gateway container runs these files as root. A
 * known-bad control entry that the build set must not have is checked the
 * same way and must be reported missing, or the check itself is broken.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "deployment/install_manifest"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "tapi_fs.h"
#include "hotspot_ts.h"

typedef struct manifest_entry {
    const char *rel;
    bool        exec;
} manifest_entry;

static const manifest_entry manifest[] = {
    { "bin/snooper.vuln", true },
    { "bin/snooper.vuln.asan", true },
    { "bin/snooper.fixed", true },
    { "bin/snooper.fixed.asan", true },
    { "bin/SOURCES", false },
};

/* Known-bad control: never staged. */
static const char *control = "bin/hotspot-ts-control-not-staged";

static void
check_entry(hotspot_ts_ctx *ctx, const char *rel, bool exec,
            tapi_kernel_issues *issues)
{
    tapi_fs_entry e;
    char          path[512];
    te_errno      rc;

    memset(&e, 0, sizeof(e));
    hotspot_ts_path(ctx, rel, path, sizeof(path));
    rc = tapi_fs_stat(ctx->iut_factory, path, &e);
    if (TE_RC_GET_ERROR(rc) == TE_ENOENT)
    {
        tapi_kernel_issues_add(issues, "deploy.missing", rel,
                               "%s is not staged", path);
        return;
    }
    if (rc != 0)
        TEST_FAIL("cannot stat %s on the IUT agent: %r", path, rc);
    RING("%s mode %o uid %u size %llu", path, e.mode, e.uid,
         (unsigned long long)e.size);
    if (TAPI_FS_TYPE(e.mode) != TAPI_FS_TYPE_REG)
        tapi_kernel_issues_add(issues, "deploy.type", rel, "mode %o", e.mode);
    if (exec && (e.mode & 0111) == 0)
        tapi_kernel_issues_add(issues, "deploy.not-executable", rel,
                               "mode %o", e.mode);
    if ((e.mode & 0022) != 0)
        tapi_kernel_issues_add(issues, "deploy.writable", rel, "mode %o",
                               e.mode);
    tapi_fs_entry_free(&e);
}

int
main(int argc, char **argv)
{
    hotspot_ts_ctx     ctx;
    tapi_kernel_issues issues;
    tapi_kernel_issues ctl;
    te_string          verdict = TE_STRING_INIT;
    size_t             i;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    tapi_kernel_issues_init(&issues);
    tapi_kernel_issues_init(&ctl);

    CHECK_RC(hotspot_ts_ctx_init(&ctx, "vuln", "plain"));

    TEST_STEP("Known-bad control: an entry that is not staged");
    check_entry(&ctx, control, true, &ctl);
    if (tapi_kernel_issues_count(&ctl) != 1)
        TEST_FAIL("the control entry %s was not reported missing: the "
                  "check is broken", control);

    TEST_STEP("Check the build set under %s", ctx.root);
    for (i = 0; i < TE_ARRAY_LEN(manifest); i++)
        check_entry(&ctx, manifest[i].rel, manifest[i].exec, &issues);

    tapi_kernel_issues_log(&issues);
    if (tapi_kernel_issues_verdict(&issues, &verdict))
        TEST_VERDICT("%s", verdict.ptr);
    TEST_SUCCESS;

cleanup:
    te_string_free(&verdict);
    tapi_kernel_issues_free(&ctl);
    tapi_kernel_issues_free(&issues);
    hotspot_ts_ctx_fini(&ctx);
    TEST_END;
}
