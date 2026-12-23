package provider

import (
	"context"
	"os"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/tchebychev/ephor/terraform-provider/internal/ephor"
)

type EphorProvider struct {
	version string
}

type EphorProviderModel struct {
	Endpoint types.String `tfsdk:"endpoint"`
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

func (p *EphorProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var config EphorProviderModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if config.Endpoint.IsUnknown() {
		resp.Diagnostics.AddError(
			"Unknown Ephor endpoint",
			"The endpoint must be known when the provider is configured.",
		)
		return
	}

	endpoint := ""
	if config.Endpoint.IsNull() {
		endpoint, _ = os.LookupEnv("EPHOR_ENDPOINT")
	} else {
		endpoint = config.Endpoint.ValueString()
	}

	var client *ephor.Client
	if strings.TrimSpace(endpoint) == "" {
		detail := "Set the endpoint attribute or EPHOR_ENDPOINT in the provider process environment."
		if !config.Endpoint.IsNull() {
			detail = "The endpoint attribute must not be empty; it takes precedence over EPHOR_ENDPOINT."
		}
		resp.Diagnostics.AddError("Missing Ephor endpoint", detail)
	} else {
		var err error
		client, err = ephor.NewClient(endpoint)
		if err != nil {
			resp.Diagnostics.AddError("Invalid Ephor endpoint", err.Error())
		}
	}

	email, emailConfigured := os.LookupEnv("EPHOR_EMAIL")
	if !emailConfigured || strings.TrimSpace(email) == "" {
		resp.Diagnostics.AddError(
			"Missing Ephor email",
			"Set EPHOR_EMAIL in the provider process environment.",
		)
	}

	password, passwordConfigured := os.LookupEnv("EPHOR_PASSWORD")
	if !passwordConfigured || password == "" {
		resp.Diagnostics.AddError(
			"Missing Ephor password",
			"Set EPHOR_PASSWORD in the provider process environment.",
		)
	}

	if resp.Diagnostics.HasError() {
		return
	}

	if err := client.Login(ctx, strings.TrimSpace(email), password); err != nil {
		resp.Diagnostics.AddError("Ephor authentication failed", err.Error())
		return
	}

	resp.ResourceData = client
	resp.DataSourceData = client
}

func (p *EphorProvider) DataSources(context.Context) []func() datasource.DataSource {
	return nil
}

func (p *EphorProvider) Resources(context.Context) []func() resource.Resource {
	return nil
}
