module github.com/acme/billing

go 1.22

toolchain go1.22.3

require (
	github.com/gin-gonic/gin v1.9.1
	github.com/acme/money v1.2.0
	golang.org/x/text v0.14.0 // indirect
	github.com/pkg/errors v0.9.1 // pinned for stack traces
	github.com/old/lib v1.0.0
)

require github.com/stretchr/testify v1.8.4

require (
	github.com/davecgh/go-spew v1.1.1 // indirect
)

replace github.com/acme/money => ../money // local fork

replace (
	github.com/old/lib v1.0.0 => github.com/new/lib v1.1.0
	golang.org/x/text v0.3.0 => golang.org/x/text v0.3.7 // another version
)

exclude golang.org/x/net v0.1.0

retract v1.0.1 // broken release
