# Private evidence storage on Google Cloud

This Terraform module models a bucket for investigation exports. It takes a project ID, a globally unique bucket name and a location. It creates no IAM grants.

Uniform bucket access disables per-object ACLs. Public access prevention limits anonymous sharing. Review project-level grants separately because authorized users may still have broad access.

Versioning helps recover overwritten evidence. A lifecycle rule targets versions after 30 days as noncurrent. This is a cost-control example, not immutable retention. Review legal holds and retention requirements before using it for real evidence.

## Test without a cloud account

Use Terraform 1.11.4 from the repository root. Initialization downloads the provider schema. All Terraform test runs use a mocked Google provider and plan only.

```sh
terraform fmt -check -recursive
terraform init -backend=false
terraform validate
terraform test
```

The first run checks access, destruction and version lifecycle settings. Negative cases reject an invalid bucket name, a numeric project number and a project ID ending in a hyphen. Supply a standard project ID. Legacy domain-scoped IDs are outside this module’s scope. To reproduce a regression locally, change uniform access to false and rerun the tests.

CI has no deploy step. Applying this module to a real project can incur charges. The tests do not check global name availability, organization policy or effective permissions.

## Review a saved plan offline

Run `python3 review_plan.py < examples/change.json` from a POSIX shell. This synthetic update changes public access prevention to inherited. The reviewer flags one policy deviation and exits 1. Inherited settings may still block public access upstream.

For an existing local plan, pipe `terraform show -json saved.tfplan | python3 review_plan.py`. Keep plan data private. The reviewer prints bucket ordinals and control names only. Run `python3 -m unittest discover -v` to reproduce the checks.

| Exit | Meaning |
| --- | --- |
| 0 | Managed buckets passed all four checks |
| 1 | Review deletion, replacement, removal from management or a missing, unknown or unsafe control |
| 2 | Cannot verify the plan, including plans with no managed buckets |

The checks cover enforced public access prevention, uniform access, enabled object versioning and disabled force destruction. They do not evaluate effective IAM, version retention or other resource types.

The reviewer also flags broad or unresolved principals in managed bucket IAM member, binding and whole-policy resources across the plan. A grant triggers review even if public access prevention blocks it. Embedded policy JSON is parsed locally. Inherited grants and the effect of conditions remain outside scope. Plans still require a managed bucket.

Plans with deferred changes exit 2 because the resource list may omit planned operations. Review a complete plan before relying on the result.

For scalar bucket controls, an explicit unknown marker must be JSON `false` to count as known. Numeric zero and null trigger review.

Whitespace around a principal triggers review in a member or binding resource. In embedded policy JSON it invalidates the policy. Check the exported values before relying on a clean result.

An IAM membership list marked element by element needs one explicit false flag per known principal. Mismatched lengths trigger review.

The reviewer flags each `resource_drift` entry for a managed bucket or its IAM resources, even when the plan would restore the controls. Compare the actual change with the intended configuration. Drift alone does not prove public exposure.

Object lifecycle deletion is reviewed even with `force_destroy = false`. A `Delete` action may be intentional. Check age and version conditions before approval.

The reviewer compares bucket retention periods in seconds. Removing or shortening an existing policy triggers review. No minimum duration is imposed on new buckets.

Soft deletion governs recovery after deletion. The reviewer flags explicit zero duration, a shorter or missing prior recovery window. If neither state provides a policy, no recovery duration is assumed.

If a plan includes `checks`, any aggregate `fail`, `error` or `unknown` status prompts review, even for checks outside storage. Only the index and status are printed. Omitted checks provide no extra assurance.

Review wildcard CORS origins against the applications that need browser access. A wildcard alone does not grant bucket IAM access.

For CORS, retention, soft deletion and lifecycle rules, nested `after_unknown` containers with only false flags or empty objects permit review of the actual values. True or malformed leaf markers trigger review.

### Reproduce a two-finding review

Run `python review_plan.py < examples/recovery.json` in a POSIX shell. The synthetic update keeps public access prevention enforced but allows any CORS origin and cuts retention from one day to one hour. Expect two issues and exit 1. The nested false markers mean the origins are known.
