## Summary

<!-- Briefly describe what changed and why. Reference the issue, e.g., Refs #12. -->

## Type of Change

- [ ] Bug fix (`fix`)
- [ ] New feature / domain (`feat`)
- [ ] Documentation / examples (`docs`)
- [ ] Refactor (`refactor`)
- [ ] CI / build / release (`ci` / `chore`)

## Checklist

- [ ] `gofmt -l cmd internal` produces no output
- [ ] `go vet ./...` passes
- [ ] `CGO_ENABLED=1 go test -race -count=1 ./...` passes with **0 skips**
- [ ] Static binary builds (`CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" ./cmd/fleet-drift`)
- [ ] `TestDomainPackagePurity` passes (no I/O or external deps in `internal/domain`)
- [ ] No shell execution (`sh -c`), no container secrets (`.Config.Env`, `.Mounts`, `.HostConfig.Binds`)
- [ ] Zero secrets, internal hostnames, or private IP addresses in code, tests, fixtures, or docs
- [ ] Docs and `examples/` updated if flags, YAML schemas, or domains changed

## Verification Output

<!-- Paste exact commands, exit codes, and pass/fail/skip counts. -->
