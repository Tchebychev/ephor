package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/provider"
)

func TestEphorProvider_Metadata(t *testing.T) {
	instance := New("test")()
	var response provider.MetadataResponse

	instance.Metadata(context.Background(), provider.MetadataRequest{}, &response)

	if response.TypeName != "ephor" {
		t.Fatalf("provider type name = %q, want %q", response.TypeName, "ephor")
	}
	if response.Version != "test" {
		t.Fatalf("provider version = %q, want %q", response.Version, "test")
	}
}

func TestEphorProvider_ExposesEndpointConfiguration(t *testing.T) {
	instance := New("test")()
	var response provider.SchemaResponse

	instance.Schema(context.Background(), provider.SchemaRequest{}, &response)

	if _, ok := response.Schema.Attributes["endpoint"]; !ok {
		t.Fatal("provider schema is missing the endpoint attribute")
	}
}

func TestEphorProvider_RegistersNoResourcesOrDataSources(t *testing.T) {
	instance := New("test")()
	ctx := context.Background()

	if resources := instance.Resources(ctx); len(resources) != 0 {
		t.Fatalf("provider registered %d resources, want none", len(resources))
	}
	if dataSources := instance.DataSources(ctx); len(dataSources) != 0 {
		t.Fatalf("provider registered %d data sources, want none", len(dataSources))
	}
}
