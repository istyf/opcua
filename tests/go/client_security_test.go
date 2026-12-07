package uatest2

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/gopcua/opcua"
	"github.com/gopcua/opcua/server"
	"github.com/gopcua/opcua/ua"
	"github.com/stretchr/testify/require"
)

func TestSecurityFromEndpointConnectsAnonymouslyWithoutCertificate(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	srv := server.New(ctx,
		server.EndPoint("127.0.0.1", 0),
		server.EnableSecurity(server.SecurityPolicyNone, ua.MessageSecurityModeNone),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
	)
	require.NoError(t, srv.Start(ctx))
	defer srv.Close(t.Context())

	endpoint := fmt.Sprintf("opc.tcp://127.0.0.1:%d", srv.PortNumber())
	endpoints, err := opcua.GetEndpoints(ctx, endpoint)
	require.NoError(t, err)
	ep, err := opcua.SelectEndpoint(endpoints, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone)
	require.NoError(t, err)
	require.Empty(t, ep.ServerCertificate)
	require.Len(t, ep.UserIdentityTokens, 1)
	policy := ep.UserIdentityTokens[0]
	require.Equal(t, ua.UserTokenTypeAnonymous, policy.TokenType)
	require.Equal(t, "anonymous_none", policy.PolicyID)

	// An explicitly configured identity forces activation to use the policy ID set from discovery.
	client, err := opcua.NewClient(ep.EndpointURL,
		opcua.AuthAnonymous(),
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.AutoReconnect(false),
	)
	require.NoError(t, err)
	require.NoError(t, client.Connect(ctx))
	defer client.Close(t.Context())
	require.NotNil(t, client.Session())
}
