package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
)

type EphorProvider struct {
	version string
}

func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &EphorProvider{version: version}
	}
}

func (p *EphorProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "ephor"
	resp.Version = p.version
}

func (p *EphorProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Attributes: map[string]schema.Attribute{
			"endpoint": schema.StringAttribute{
				Optional:    true,
				Description: "Base URL of the Ephor server. Can also be set with EPHOR_ENDPOINT.",
			},
		},
	}
}

func (p *EphorProvider) Configure(context.Context, provider.ConfigureRequest, *provider.ConfigureResponse) {
}

func (p *EphorProvider) DataSources(context.Context) []func() datasource.DataSource {
	return nil
}

func (p *EphorProvider) Resources(context.Context) []func() resource.Resource {
	return nil
}
