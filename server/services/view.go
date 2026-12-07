package services

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopcua/opcua/id"
	"github.com/gopcua/opcua/server/types"
	"github.com/gopcua/opcua/ua"
	"github.com/gopcua/opcua/ualog"
	"github.com/gopcua/opcua/uasc"
)

type ViewServiceBackend interface {
	HandlerRegistrator
	NamespaceProvider
	NodeProvider
	Config() types.ServerConfig
}

// ViewService implements the View Service Set.
//
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.9
type ViewService struct {
	backend               ViewServiceBackend
	maxBrowseOperations   uint32
	maxContinuationPoints uint32

	continuationMu     sync.Mutex
	continuationPoints map[string]browseContinuation
	nextContinuationID atomic.Uint64
}

type browseContinuation struct {
	references []*ua.ReferenceDescription
	pageSize   uint32
}

func NewViewService(b ViewServiceBackend) *ViewService {
	vs := &ViewService{
		backend:               b,
		maxBrowseOperations:   b.Config().MaxBrowseOperationsPerCall(),
		maxContinuationPoints: b.Config().MaxBrowseContinuationPoints(),
		continuationPoints:    make(map[string]browseContinuation),
	}

	b.RegisterHandler(id.BrowseRequest_Encoding_DefaultBinary, vs.Browse)
	b.RegisterHandler(id.BrowseNextRequest_Encoding_DefaultBinary, vs.BrowseNext)
	b.RegisterHandler(id.TranslateBrowsePathsToNodeIDsRequest_Encoding_DefaultBinary, vs.TranslateBrowsePathsToNodeIDs)
	b.RegisterHandler(id.RegisterNodesRequest_Encoding_DefaultBinary, vs.RegisterNodes)
	b.RegisterHandler(id.UnregisterNodesRequest_Encoding_DefaultBinary, vs.UnregisterNodes)

	return vs
}

var newViewServiceLogAttribute = newServiceLogAttributeCreatorForSet("view")

func isEmptyViewDescription(view *ua.ViewDescription) bool {
	if view == nil {
		return true
	}
	if view.ViewID != nil && !view.ViewID.Equal(noNodeID) {
		return false
	}
	return view.Timestamp.IsZero() && view.ViewVersion == 0
}

func validateBrowseView(view *ua.ViewDescription) error {
	if isEmptyViewDescription(view) {
		return nil
	}
	if view == nil {
		return nil
	}
	if view.ViewID == nil || view.ViewID.Equal(noNodeID) {
		return ua.StatusBadViewParameterMismatch
	}
	if !view.Timestamp.IsZero() {
		return ua.StatusBadViewTimestampInvalid
	}
	if view.ViewVersion != 0 {
		return ua.StatusBadViewVersionInvalid
	}
	return ua.StatusBadViewIDUnknown
}

func isValidBrowseDirection(direction ua.BrowseDirection) bool {
	switch direction {
	case ua.BrowseDirectionForward, ua.BrowseDirectionInverse, ua.BrowseDirectionBoth:
		return true
	default:
		return false
	}
}

func isAllReferences(referenceTypeID *ua.NodeID) bool {
	return referenceTypeID == nil || referenceTypeID.Equal(noNodeID)
}

func newBrowseResponse(requestHandle uint32, resultCount int) *ua.BrowseResponse {
	return &ua.BrowseResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      requestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		Results:         make([]*ua.BrowseResult, resultCount),
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}
}

func newBrowseNextResponse(requestHandle uint32, resultCount int) *ua.BrowseNextResponse {
	return &ua.BrowseNextResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      requestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		Results:         make([]*ua.BrowseResult, resultCount),
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}
}

func trimReferenceDescriptionByResultMask(ref *ua.ReferenceDescription, mask uint32) *ua.ReferenceDescription {
	if ref == nil {
		return nil
	}
	if mask == uint32(ua.BrowseResultMaskAll) {
		return ref
	}

	trimmed := &ua.ReferenceDescription{}
	trimmed.NodeID = ref.NodeID
	if mask&uint32(ua.BrowseResultMaskReferenceTypeID) != 0 {
		trimmed.ReferenceTypeID = ref.ReferenceTypeID
	}
	if mask&uint32(ua.BrowseResultMaskIsForward) != 0 {
		trimmed.IsForward = ref.IsForward
	}
	if mask&uint32(ua.BrowseResultMaskNodeClass) != 0 {
		trimmed.NodeClass = ref.NodeClass
	}
	if mask&uint32(ua.BrowseResultMaskBrowseName) != 0 {
		trimmed.BrowseName = ref.BrowseName
	}
	if mask&uint32(ua.BrowseResultMaskDisplayName) != 0 {
		trimmed.DisplayName = ref.DisplayName
	}
	if mask&uint32(ua.BrowseResultMaskTypeDefinition) != 0 {
		trimmed.TypeDefinition = ref.TypeDefinition
	}
	return trimmed
}

func applyBrowseResultMask(result *ua.BrowseResult, mask uint32) *ua.BrowseResult {
	if result == nil || len(result.References) == 0 {
		return result
	}

	trimmed := &ua.BrowseResult{
		StatusCode:        result.StatusCode,
		ContinuationPoint: result.ContinuationPoint,
		References:        make([]*ua.ReferenceDescription, len(result.References)),
	}
	for i, ref := range result.References {
		trimmed.References[i] = trimReferenceDescriptionByResultMask(ref, mask)
	}
	return trimmed
}

func (s *ViewService) newContinuationPoint() []byte {
	id := s.nextContinuationID.Add(1)
	return []byte(strconv.FormatUint(id, 10))
}

func (s *ViewService) storeBrowseContinuation(references []*ua.ReferenceDescription, pageSize uint32) ([]byte, bool) {
	if len(references) == 0 {
		return nil, true
	}
	s.continuationMu.Lock()
	defer s.continuationMu.Unlock()

	if s.maxContinuationPoints > 0 && uint32(len(s.continuationPoints)) >= s.maxContinuationPoints {
		return nil, false
	}

	token := s.newContinuationPoint()
	s.continuationPoints[string(token)] = browseContinuation{
		references: references,
		pageSize:   pageSize,
	}
	return token, true
}

func (s *ViewService) takeBrowseContinuation(token []byte) (browseContinuation, bool) {
	s.continuationMu.Lock()
	defer s.continuationMu.Unlock()

	key := string(token)
	cont, ok := s.continuationPoints[key]
	if ok {
		delete(s.continuationPoints, key)
	}
	return cont, ok
}

func (s *ViewService) releaseBrowseContinuation(token []byte) {
	s.continuationMu.Lock()
	delete(s.continuationPoints, string(token))
	s.continuationMu.Unlock()
}

func (s *ViewService) applyBrowseReferenceLimit(result *ua.BrowseResult, requestedMax uint32) *ua.BrowseResult {
	if result == nil || result.StatusCode != ua.StatusOK || requestedMax == 0 || len(result.References) <= int(requestedMax) {
		return result
	}

	limited := &ua.BrowseResult{
		StatusCode: result.StatusCode,
		References: append([]*ua.ReferenceDescription(nil), result.References[:requestedMax]...),
	}
	token, ok := s.storeBrowseContinuation(
		append([]*ua.ReferenceDescription(nil), result.References[requestedMax:]...),
		requestedMax,
	)
	if !ok {
		return &ua.BrowseResult{StatusCode: ua.StatusBadNoContinuationPoints}
	}
	limited.ContinuationPoint = token
	return limited
}

func (s *ViewService) resumeBrowseContinuation(token []byte) *ua.BrowseResult {
	cont, ok := s.takeBrowseContinuation(token)
	if !ok {
		return &ua.BrowseResult{StatusCode: ua.StatusBadContinuationPointInvalid}
	}

	result := &ua.BrowseResult{StatusCode: ua.StatusOK}
	if cont.pageSize == 0 || len(cont.references) <= int(cont.pageSize) {
		result.References = cont.references
		return result
	}

	result.References = append([]*ua.ReferenceDescription(nil), cont.references[:cont.pageSize]...)
	nextToken, ok := s.storeBrowseContinuation(
		append([]*ua.ReferenceDescription(nil), cont.references[cont.pageSize:]...),
		cont.pageSize,
	)
	if !ok {
		return &ua.BrowseResult{StatusCode: ua.StatusBadNoContinuationPoints}
	}
	result.ContinuationPoint = nextToken
	return result
}

func (s *ViewService) browseNode(ctx context.Context, desc *ua.BrowseDescription) *ua.BrowseResult {
	if desc == nil || desc.NodeID == nil {
		return &ua.BrowseResult{StatusCode: ua.StatusBadNodeIDInvalid}
	}
	if !isValidBrowseDirection(desc.BrowseDirection) {
		return &ua.BrowseResult{StatusCode: ua.StatusBadBrowseDirectionInvalid}
	}
	if !isAllReferences(desc.ReferenceTypeID) {
		refType := s.backend.Node(desc.ReferenceTypeID)
		if refType == nil || refType.NodeClass() != ua.NodeClassReferenceType {
			return &ua.BrowseResult{StatusCode: ua.StatusBadReferenceTypeIDInvalid}
		}
	}

	ns, err := s.backend.Namespace(int(desc.NodeID.Namespace()))
	if err != nil {
		return &ua.BrowseResult{StatusCode: ua.StatusBadNodeIDUnknown}
	}
	if ns.Node(desc.NodeID) == nil {
		return &ua.BrowseResult{StatusCode: ua.StatusBadNodeIDUnknown}
	}

	result := ns.Browse(ctx, desc)
	if result == nil {
		return &ua.BrowseResult{StatusCode: ua.StatusBadInternalError}
	}

	return result
}

// Browse implements OPC UA Part 4 §5.9.2 for the currently supported server model.
// It validates request- and operation-level parameters, applies result masks and
// per-node reference limits, and creates continuation points for truncated results.
// Only the empty view is currently supported; non-empty views are rejected with
// view-specific service errors instead of being silently ignored.
//
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.9.2
func (s *ViewService) Browse(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	ctx = ualog.WithAttrs(ctx, newViewServiceLogAttribute("browse"))
	logServiceRequest(ctx, r)

	req, err := safeReq[*ua.BrowseRequest](r)
	if err != nil {
		return nil, err
	}
	if len(req.NodesToBrowse) == 0 {
		return nil, ua.StatusBadNothingToDo
	}
	if s.maxBrowseOperations > 0 && uint32(len(req.NodesToBrowse)) > s.maxBrowseOperations {
		return nil, ua.StatusBadTooManyOperations
	}
	if err := validateBrowseView(req.View); err != nil {
		return nil, err
	}

	resp := newBrowseResponse(req.RequestHeader.RequestHandle, len(req.NodesToBrowse))

	for i := range req.NodesToBrowse {
		br := req.NodesToBrowse[i]
		ualog.Debug(ctx, "browsing node",
			ualog.Any("node_id", br.NodeID),
			ualog.Any("dir", br.BrowseDirection),
			ualog.Any("subtypes", br.IncludeSubtypes),
			ualog.String("ref", fmt.Sprint(br.ReferenceTypeID)),
		)

		result := s.browseNode(ctx, br)
		result = applyBrowseResultMask(result, br.ResultMask)
		resp.Results[i] = s.applyBrowseReferenceLimit(result, req.RequestedMaxReferencesPerNode)
	}

	return resp, nil
}

func SuitableReference(_ context.Context, srv types.Server, desc *ua.BrowseDescription, ref types.ReferenceWrapper) bool {
	if !suitableDirection(desc.BrowseDirection, ref.IsForward(), isSymmetricReferenceType(srv, ref.ReferenceType())) {
		return false
	}
	if !suitableRefType(srv, desc.ReferenceTypeID, ref.ReferenceType(), desc.IncludeSubtypes) {
		return false
	}
	if desc.NodeClassMask > 0 && desc.NodeClassMask&uint32(ref.NodeClass()) == 0 {
		return false
	}
	return true
}

func isSymmetricReferenceType(srv types.Server, refTypeID *ua.NodeID) bool {
	if srv == nil || refTypeID == nil {
		return false
	}
	refType, ok := srv.Node(refTypeID).(types.ReferenceTypeNode)
	if !ok {
		return false
	}
	return refType.IsSymetrical()
}

func suitableDirection(bd ua.BrowseDirection, isForward, isSymmetric bool) bool {
	switch {
	case bd == ua.BrowseDirectionBoth:
		return true
	case bd == ua.BrowseDirectionForward && isForward:
		return true
	case bd == ua.BrowseDirectionInverse && !isForward && !isSymmetric:
		return true
	default:
		return false
	}
}

var noNodeID = ua.NewNumericNodeID(0, 0)

func suitableRefType(srv types.Server, ref1, ref2 *ua.NodeID, subtypes bool) bool {
	if ref1 == nil || ref2 == nil {
		return false
	}
	if ref1.Equal(noNodeID) {
		// refType is not specified in browse description. Return all types
		return true
	}
	if ref1.Equal(ref2) {
		return true
	}
	if !subtypes {
		return false
	}
	return referenceTypeHasSubtype(srv, ref1, ref2)
}

func referenceTypeHasSubtype(srv types.Server, requested, candidate *ua.NodeID) bool {
	for _, nid := range getSubtypeRefs(srv, requested, nil) {
		if nid.Equal(candidate) {
			return true
		}
	}
	return false
}

func getSubtypeRefs(srv NamespaceProvider, nid *ua.NodeID, visited map[string]struct{}) []*ua.NodeID {
	ns, err := srv.Namespace(int(nid.Namespace()))
	if err != nil {
		return nil
	}

	node := ns.Node(nid)
	if node == nil {
		return nil
	}
	refsCollection := node.References()
	if refsCollection == nil {
		return nil
	}
	if visited == nil {
		visited = make(map[string]struct{})
	}
	key := nid.String()
	if _, ok := visited[key]; ok {
		return nil
	}
	visited[key] = struct{}{}

	refs := make([]*ua.NodeID, 0, refsCollection.Count())

	for ref := range refsCollection.Find(func(r types.ReferenceWrapper) bool {
		return r.IsReferenceType(id.HasSubtype) && r.IsForward()
	}) {
		target := ref.TargetNodeID()
		if target == nil || target.NodeID == nil || target.ServerIndex != 0 {
			continue
		}
		refs = append(refs, target.NodeID)
		refs = append(refs, getSubtypeRefs(srv, target.NodeID, visited)...)
	}

	return refs
}

// BrowseNext resumes or releases continuation points created by Browse.
// It preserves request order, validates continuation point tokens per operation,
// and enforces the same batch limit as Browse.
//
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.9.3
func (s *ViewService) BrowseNext(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	ctx = ualog.WithAttrs(ctx, newViewServiceLogAttribute("browse next"))
	logServiceRequest(ctx, r)

	req, err := safeReq[*ua.BrowseNextRequest](r)
	if err != nil {
		return nil, err
	}
	if len(req.ContinuationPoints) == 0 {
		return nil, ua.StatusBadNothingToDo
	}
	if s.maxBrowseOperations > 0 && uint32(len(req.ContinuationPoints)) > s.maxBrowseOperations {
		return nil, ua.StatusBadTooManyOperations
	}
	if req.ReleaseContinuationPoints {
		for _, token := range req.ContinuationPoints {
			s.releaseBrowseContinuation(token)
		}
		return newBrowseNextResponse(req.RequestHeader.RequestHandle, 0), nil
	}

	resp := newBrowseNextResponse(req.RequestHeader.RequestHandle, len(req.ContinuationPoints))
	for i, token := range req.ContinuationPoints {
		resp.Results[i] = s.resumeBrowseContinuation(token)
	}
	return resp, nil
}

// TranslateBrowsePathsToNodeIDs resolves each path in request order and returns
// every matching local target. Remote references report the first unprocessed
// path element so the caller can continue on the remote server.
//
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.9.4
func (s *ViewService) TranslateBrowsePathsToNodeIDs(ctx context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
	ctx = ualog.WithAttrs(ctx, newViewServiceLogAttribute("translate browse paths to node ids"))
	logServiceRequest(ctx, r)

	req, err := safeReq[*ua.TranslateBrowsePathsToNodeIDsRequest](r)
	if err != nil {
		return nil, err
	}
	if len(req.BrowsePaths) == 0 {
		return nil, ua.StatusBadNothingToDo
	}

	resp := &ua.TranslateBrowsePathsToNodeIDsResponse{
		ResponseHeader:  NewResponseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
		Results:         make([]*ua.BrowsePathResult, len(req.BrowsePaths)),
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}
	for i, path := range req.BrowsePaths {
		resp.Results[i] = s.translateBrowsePath(path)
	}
	return resp, nil
}

func (s *ViewService) translateBrowsePath(path *ua.BrowsePath) *ua.BrowsePathResult {
	if path == nil || path.StartingNode == nil {
		return &ua.BrowsePathResult{StatusCode: ua.StatusBadNodeIDInvalid}
	}
	start := s.backend.Node(path.StartingNode)
	if start == nil {
		return &ua.BrowsePathResult{StatusCode: ua.StatusBadNodeIDUnknown}
	}
	if path.RelativePath == nil || len(path.RelativePath.Elements) == 0 {
		return &ua.BrowsePathResult{StatusCode: ua.StatusBadNothingToDo}
	}
	for _, element := range path.RelativePath.Elements {
		if element == nil || element.TargetName == nil || element.TargetName.Name == "" {
			return &ua.BrowsePathResult{StatusCode: ua.StatusBadBrowseNameInvalid}
		}
	}

	result := &ua.BrowsePathResult{StatusCode: ua.StatusOK}
	candidates := []types.Node{start}
	for i, element := range path.RelativePath.Elements {
		candidates = s.followBrowsePathElement(candidates, element, uint32(i), result)
		if len(candidates) == 0 {
			break
		}
	}
	for _, target := range candidates {
		result.Targets = append(result.Targets, &ua.BrowsePathTarget{
			TargetID:           &ua.ExpandedNodeID{NodeID: target.ID()},
			RemainingPathIndex: math.MaxUint32,
		})
	}
	if len(result.Targets) == 0 {
		result.StatusCode = ua.StatusBadNoMatch
	}
	return result
}

func (s *ViewService) followBrowsePathElement(candidates []types.Node, element *ua.RelativePathElement, index uint32, result *ua.BrowsePathResult) []types.Node {
	var referenceTypes map[string]struct{}
	if !isAllReferences(element.ReferenceTypeID) {
		referenceTypes = map[string]struct{}{element.ReferenceTypeID.String(): {}}
		if element.IncludeSubtypes {
			for _, subtype := range getSubtypeRefs(s.backend, element.ReferenceTypeID, nil) {
				referenceTypes[subtype.String()] = struct{}{}
			}
		}
	}

	type targetKey struct {
		nodeID       string
		namespaceURI string
		serverIndex  uint32
	}
	seen := make(map[targetKey]struct{})
	var next []types.Node
	for _, candidate := range candidates {
		refs := candidate.References()
		if refs == nil {
			continue
		}
		for ref := range refs.All() {
			if ref.IsForward() == element.IsInverse {
				continue
			}
			if referenceTypes != nil {
				if _, ok := referenceTypes[ref.ReferenceType().String()]; !ok {
					continue
				}
			}
			targetID := ref.TargetNodeID()
			if targetID == nil || targetID.NodeID == nil {
				continue
			}
			key := targetKey{nodeID: targetID.NodeID.String(), namespaceURI: targetID.NamespaceURI, serverIndex: targetID.ServerIndex}
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}

			if targetID.ServerIndex != 0 {
				// The target name at this hop still needs to be checked on the remote server.
				result.StatusCode = ua.StatusUncertainReferenceOutOfServer
				result.Targets = append(result.Targets, &ua.BrowsePathTarget{TargetID: targetID, RemainingPathIndex: index})
				continue
			}

			var target types.Node
			if targetID.NamespaceURI == "" {
				target = s.backend.Node(targetID.NodeID)
			} else {
				// The NodeID inside the ExpandedNodeID cannot be used with a local namespace index.
				target = ref.TargetNode()
			}
			if target == nil {
				continue
			}
			if name := target.BrowseName(); name != nil && *name == *element.TargetName {
				next = append(next, target)
			}
		}
	}
	return next
}

// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.9.5
func (s *ViewService) RegisterNodes(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	ctx = ualog.WithAttrs(ctx, newViewServiceLogAttribute("register nodes"))
	logServiceRequest(ctx, r)

	req, err := safeReq[*ua.RegisterNodesRequest](r)
	if err != nil {
		return nil, err
	}

	return serviceUnsupported(req.RequestHeader), nil
}

// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.9.6
func (s *ViewService) UnregisterNodes(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	ctx = ualog.WithAttrs(ctx, newViewServiceLogAttribute("unregister nodes"))
	logServiceRequest(ctx, r)

	req, err := safeReq[*ua.UnregisterNodesRequest](r)
	if err != nil {
		return nil, err
	}

	return serviceUnsupported(req.RequestHeader), nil
}
