package main

import (
	"context"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/tchebychev/ephor/terraform-provider/internal/provider"
)

var version = "dev"

func main() {
	opts := providerserver.ServeOpts{
		Address:         "registry.terraform.io/tchebychev/ephor",
		ProtocolVersion: 6,
	}

	if err := providerserver.Serve(context.Background(), provider.New(version), opts); err != nil {
		log.Fatal(err)
	}
}
