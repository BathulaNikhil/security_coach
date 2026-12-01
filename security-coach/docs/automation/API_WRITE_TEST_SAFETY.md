# API write test safety

Write tests run only when **all** are true:

1. `--allow-api-write-tests`
2. `test_environment` / `isolated_test_environment` in auth config
3. `safe_write_path` + `safe_write_body` + `safe_write_cleanup_body`
4. Phase 14 authorized test-account confirmation
5. Method is not DELETE

Flow: low-role attempt → owner synthetic write → cleanup. Evidence stores statuses and identity refs only.
