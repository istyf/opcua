package opcua

import (
	"context"
	"math"
	"testing"

	"github.com/gopcua/opcua/ua"
	"github.com/stretchr/testify/require"
)

func TestNodeTranslateBrowsePaths(t *testing.T) {
	firstID := ua.NewNumericNodeID(2, 100)
	first := completeTranslatedTarget(firstID)
	second := completeTranslatedTarget(ua.NewNumericNodeID(2, 200))
	partial := &ua.BrowsePathTarget{TargetID: first.TargetID, RemainingPathIndex: 1}
	remote := &ua.BrowsePathTarget{
		TargetID:           ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 100), "urn:remote", 2),
		RemainingPathIndex: math.MaxUint32,
	}
	withURI := &ua.BrowsePathTarget{
		TargetID:           ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 100), "urn:namespace", 0),
		RemainingPathIndex: math.MaxUint32,
	}
	withMissingURI := completeTranslatedTarget(ua.NewNumericNodeID(0, 100))
	withMissingURI.TargetID.NodeID.SetURIFlag()

	cases := []struct {
		name       string
		response   ua.Response
		wantID     *ua.NodeID
		wantStatus error
		wantError  string
	}{
		{name: "local target", response: translateBrowsePathsResponse(first), wantID: firstID},
		{name: "multiple local targets", response: translateBrowsePathsResponse(first, second), wantID: firstID},
		{name: "valid first target with partial later target", response: translateBrowsePathsResponse(first, partial), wantID: firstID},
		{name: "partial first target", response: translateBrowsePathsResponse(partial, second), wantError: "partially resolved"},
		{name: "remote first target", response: translateBrowsePathsResponse(remote, second), wantError: "remote server"},
		{name: "local target with namespace URI", response: translateBrowsePathsResponse(withURI), wantError: "namespace URI"},
		{name: "namespace URI flag without URI", response: translateBrowsePathsResponse(withMissingURI), wantError: "namespace URI"},
		{name: "missing response", wantStatus: ua.StatusBadUnexpectedError},
		{name: "typed nil response", response: (*ua.TranslateBrowsePathsToNodeIDsResponse)(nil), wantStatus: ua.StatusBadUnexpectedError},
		{name: "missing results", response: &ua.TranslateBrowsePathsToNodeIDsResponse{}, wantStatus: ua.StatusBadUnexpectedError},
		{
			name:       "nil first result",
			response:   &ua.TranslateBrowsePathsToNodeIDsResponse{Results: []*ua.BrowsePathResult{nil}},
			wantStatus: ua.StatusBadUnexpectedError,
		},
		{name: "missing targets", response: translateBrowsePathsResponse(), wantError: "missing first target"},
		{name: "nil first target", response: translateBrowsePathsResponse(nil, second), wantError: "missing first target"},
		{
			name:      "missing expanded NodeID",
			response:  translateBrowsePathsResponse(&ua.BrowsePathTarget{RemainingPathIndex: math.MaxUint32}),
			wantError: "missing target NodeID",
		},
		{name: "missing embedded NodeID", response: translateBrowsePathsResponse(completeTranslatedTarget(nil)), wantError: "missing target NodeID"},
		{
			name:      "null numeric NodeID",
			response:  translateBrowsePathsResponse(completeTranslatedTarget(ua.NewTwoByteNodeID(0))),
			wantError: "null NodeID",
		},
		{
			name:      "null string NodeID",
			response:  translateBrowsePathsResponse(completeTranslatedTarget(ua.NewStringNodeID(0, ""))),
			wantError: "null NodeID",
		},
		{
			name:      "null byte string NodeID",
			response:  translateBrowsePathsResponse(completeTranslatedTarget(ua.NewByteStringNodeID(0, nil))),
			wantError: "null NodeID",
		},
		{
			name:      "null GUID NodeID",
			response:  translateBrowsePathsResponse(completeTranslatedTarget(ua.NewGUIDNodeID(0, "00000000-0000-0000-0000-000000000000"))),
			wantError: "null NodeID",
		},
		{
			name: "uncertain status takes precedence",
			response: &ua.TranslateBrowsePathsToNodeIDsResponse{Results: []*ua.BrowsePathResult{{
				StatusCode: ua.StatusUncertainReferenceOutOfServer,
				Targets:    []*ua.BrowsePathTarget{remote},
			}}},
			wantStatus: ua.StatusUncertainReferenceOutOfServer,
		},
		{
			name: "bad status takes precedence",
			response: &ua.TranslateBrowsePathsToNodeIDsResponse{Results: []*ua.BrowsePathResult{{
				StatusCode: ua.StatusBadNoMatch,
			}}},
			wantStatus: ua.StatusBadNoMatch,
		},
	}

	methods := []struct {
		name string
		call func(context.Context, *Node) (*ua.NodeID, error)
	}{
		{
			name: "TranslateBrowsePathsToNodeIDs",
			call: func(ctx context.Context, node *Node) (*ua.NodeID, error) {
				return node.TranslateBrowsePathsToNodeIDs(ctx, []*ua.QualifiedName{
					{NamespaceIndex: 2, Name: "Identification"},
					{NamespaceIndex: 2, Name: "SerialNumber"},
				})
			},
		},
		{
			name: "TranslateBrowsePathInNamespaceToNodeID",
			call: func(ctx context.Context, node *Node) (*ua.NodeID, error) {
				return node.TranslateBrowsePathInNamespaceToNodeID(ctx, 2, "Identification.SerialNumber")
			},
		},
	}
	for _, method := range methods {
		t.Run(method.name, func(t *testing.T) {
			for _, tt := range cases {
				t.Run(tt.name, func(t *testing.T) {
					node := NewNode(ua.NewNumericNodeID(2, 1), translateBrowsePathsClient{response: tt.response})
					var got *ua.NodeID
					var err error
					require.NotPanics(t, func() { got, err = method.call(t.Context(), node) })
					switch {
					case tt.wantStatus != nil:
						require.Equal(t, tt.wantStatus, err)
					case tt.wantError != "":
						require.ErrorContains(t, err, tt.wantError)
					default:
						require.NoError(t, err)
					}
					require.Equal(t, tt.wantID, got)
				})
			}
		})
	}
}

func completeTranslatedTarget(nodeID *ua.NodeID) *ua.BrowsePathTarget {
	return &ua.BrowsePathTarget{
		TargetID:           &ua.ExpandedNodeID{NodeID: nodeID},
		RemainingPathIndex: math.MaxUint32,
	}
}

func translateBrowsePathsResponse(targets ...*ua.BrowsePathTarget) *ua.TranslateBrowsePathsToNodeIDsResponse {
	return &ua.TranslateBrowsePathsToNodeIDsResponse{Results: []*ua.BrowsePathResult{{StatusCode: ua.StatusOK, Targets: targets}}}
}

type translateBrowsePathsClient struct {
	ClientInterface
	response ua.Response
}

func (c translateBrowsePathsClient) Send(_ context.Context, _ ua.Request, handle func(ua.Response) error) error {
	return handle(c.response)
}
