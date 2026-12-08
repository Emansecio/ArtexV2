# ArtexV2

- Toolchain PATH: `export PATH="$HOME/.local/go/bin:/opt/homebrew/opt/postgresql@17/bin:/opt/homebrew/bin:$HOME/.local/bin:$PATH"`
- Verification: run `scripts/verify.sh` (or targeted `go test -race`, `(cd norma && go test -race ./...)`, `(cd web && npx tsc --noEmit && npm run test:i18n && npm run test:arch)`).
