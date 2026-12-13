# 01_scope-lock - confirm allowed CIDRs and exclusions

One job: verify the engagement allowlist before any socket or scan opens.

## Inputs
- Reference (every run): `config/scope.yaml`
- Reference (every run): `../../_shared/scope-rules.md`

Do NOT load: other stages' outputs, raw Nmap XMLs, or `src/` implementation files.

## Process
1. If `config/scope.yaml` is missing or empty, stop and report it.
2. Verify `allowed_cidrs`, `excluded_ips`, `allowed_domains`, and `rate_limit_rpm` match the engagement authorization.
3. Run `uv run pytest tests/test_scope.py` from the `stage1-netrecon` root.
4. Record the confirmed scope summary in `output/scope_confirmed.md`.

## Outputs
- `scope_confirmed.md` -> `output/`

## Check
A person confirms scope targets and exclusions in `output/scope_confirmed.md` before any scan launches.
