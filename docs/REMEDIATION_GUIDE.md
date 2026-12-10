# Remediation Guide

1. **Plan**: Call `generate_fix_plan(scan_run_id)` to group findings by safety level (`safe`, `review_required`, `high_risk`, `manual`) and generate unified diff previews where supported.
2. **Preview**: Call `preview_fix(action_id)` to inspect exact changes and potential side effects.
3. **Approve**: Call `approve_fix(action_id, decision="approved", approver="...")`. `apply_approved_fix` refuses to run without an approval record.
4. **Apply**: Call `apply_approved_fix(action_id)` to create a pre-edit backup and apply the patch.
5. **Verify**: Call `verify_fix(action_id)` to re-scan the project and confirm resolution.
6. **Rollback**: Call `rollback_fix(action_id)` to restore the original file from backup if needed.
