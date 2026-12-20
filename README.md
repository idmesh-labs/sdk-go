# idmesh-sdk-go

The Go SDK for integrating a Go system with an idmesh authority.

**Status: Phase 1 skeleton.** Configuration and URL helpers only.

## Layout

```
idmesh/client.go   package idmesh (Client, Config, Version)
go.mod
```

## Check

```sh
go vet ./...
go build ./...
```

## Example

```go
package main

import (
	"fmt"

	"github.com/idmesh/idmesh-go/idmesh"
)

func main() {
	c := idmesh.NewClient(idmesh.Config{
		AuthorityURL: "http://10.20.30.40:8080",
		ClientID:     "portal",
		RedirectURI:  "http://localhost:8080/callback",
	})
	fmt.Println(c.AuthorizeURL("state-123"))
}
```

## Documentation

- [SDK integration](../docs/sdk-integration.md)
- [Protocol](../docs/protocol.md)
- OpenAPI contract: [idmesh-spec](../idmesh-spec/openapi)
