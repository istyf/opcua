package services

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopcua/opcua/id"
	srvctx "github.com/gopcua/opcua/server/context"
	"github.com/gopcua/opcua/server/types"
	"github.com/gopcua/opcua/ua"
	"github.com/gopcua/opcua/ualog"
	"github.com/gopcua/opcua/uasc"
)

type MonitoredItemServiceBackend interface {
	HandlerRegistrator
	NamespaceProvider
	SessionProvider
	SubscriptionProvider
}

// MonitoredItemService implements the MonitoredItem Service Set.
//
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.12
type MonitoredItemService struct {
	backend MonitoredItemServiceBackend

	mu sync.Mutex

	// items tracked by ID
	items map[uint32]*MonitoredItem
	// items tracked by node
	nodes map[string][]*MonitoredItem
	// items tracked by subscription
	subs map[types.SubscriptionID][]*MonitoredItem

	previousID atomic.Uint32
}

func NewMonitoredItemService(b MonitoredItemServiceBackend) *MonitoredItemService {
	mis := &MonitoredItemService{
		backend:    b,
		items:      make(map[uint32]*MonitoredItem),
		nodes:      make(map[string][]*MonitoredItem),
		subs:       make(map[types.SubscriptionID][]*MonitoredItem),
		previousID: atomic.Uint32{},
	}

	// b.registerHandler(id.MonitoredItemCreateRequest_Encoding_DefaultBinary, mis.MonitoredItemCreate)
	b.RegisterHandler(id.CreateMonitoredItemsRequest_Encoding_DefaultBinary, mis.CreateMonitoredItems)
	// b.registerHandler(id.MonitoredItemModifyRequest_Encoding_DefaultBinary, mis.MonitoredItemModify)
	b.RegisterHandler(id.ModifyMonitoredItemsRequest_Encoding_DefaultBinary, mis.ModifyMonitoredItems)
	b.RegisterHandler(id.SetMonitoringModeRequest_Encoding_DefaultBinary, mis.SetMonitoringMode)
	b.RegisterHandler(id.SetTriggeringRequest_Encoding_DefaultBinary, mis.SetTriggering)
	b.RegisterHandler(id.DeleteMonitoredItemsRequest_Encoding_DefaultBinary, mis.DeleteMonitoredItems)

	return mis
}

var newMonitoredItemServiceLogAttribute = newServiceLogAttributeCreatorForSet("monitoreditem")

// function to get rid of all references to a specific Monitored Item (by ID number)
func (s *MonitoredItemService) DeleteMonitoredItem(id uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.items[id]
	if !ok {
		// id does not exist.
		return
	}

	if item == nil || item.Req == nil || item.Req.ItemToMonitor == nil || item.Req.ItemToMonitor.NodeID == nil {
		return
	}
	nodeid := item.Req.ItemToMonitor.NodeID.String()

	if s == nil || s.nodes == nil || s.nodes[nodeid] == nil {
		return
	}

	// delete the monitored item from all nodes
	// was using slices.DeleteFunc but that is from a newer go version so we'll do it manually with /exp/slices
	// we've got to go backwards because we're deleting from the slice as we go.
	// I'm guessing this loop is less efficient than slices.DeleteFunc but it's what we've got.
	delete(s.items, id)
	for i, n := range slices.Backward(s.nodes[nodeid]) {
		if n == nil {
			continue
		}
		if n.ID == id {
			s.nodes[nodeid] = slices.Delete(s.nodes[nodeid], i, i+1)
		}
	}
	//slices.DeleteFunc(s.Nodes[nodeid], func(i *MonitoredItem) bool { return i.ID == item.ID })
	if len(s.nodes[nodeid]) == 0 {
		delete(s.nodes, nodeid)
	}

	for i, n := range slices.Backward(s.subs[item.Sub.ID]) {
		if n == nil {
			continue
		}
		if n.ID == id {
			s.subs[item.Sub.ID] = slices.Delete(s.subs[item.Sub.ID], i, i+1)
		}
	}
	//slices.DeleteFunc(s.Subs[item.Sub.ID], func(i *MonitoredItem) bool { return i.ID == item.ID })
	if len(s.subs[item.Sub.ID]) == 0 {
		delete(s.subs, item.Sub.ID)
	}
}

// function to delete all monitored items associated with a specific sub (as indicated by id number)
func (s *MonitoredItemService) DeleteSub(id types.SubscriptionID) {
	s.mu.Lock()
	items, ok := s.subs[id]
	delete(s.subs, id)
	s.mu.Unlock()

	if !ok {
		return
	}

	for i := range items {
		if items[i] != nil {
			s.DeleteMonitoredItem(items[i].ID)
		}
	}
}

func (s *MonitoredItemService) ChangeNotification(ctx context.Context, n *ua.NodeID) {

	s.mu.Lock()
	defer s.mu.Unlock()
	items, ok := s.nodes[n.String()]

	if !ok {
		// this node isn't monitored - don't have to do anything.
		return
	}

	ns, err := s.backend.Namespace(int(n.Namespace()))
	if err != nil {
		ualog.Error(ctx, "unable to get namespace", err,
			ualog.Namespace(n.Namespace()),
		)
		// continue anyway to return one StatusBad per item
	}

	for i := range items {
		item := items[i]
		if item == nil || item.Sub == nil {
			continue
		}
		if item.Kind != monitoredItemKindDataChange {
			continue
		}
		val := new(ua.MonitoredItemNotification)
		val.ClientHandle = item.Req.RequestedParameters.ClientHandle
		if err != nil {
			val.Value = &ua.DataValue{}
			val.Value.Status = ua.StatusBad
			val.Value.EncodingMask |= ua.DataValueStatusCode
			item.Sub.NotifyChannel <- subscriptionDataChangeNotification(item, val)
			continue
		}
		itemCtx := ctx
		if item.Sub.session != nil {
			itemCtx = srvctx.WithPreferedLocales(ctx, item.Sub.session.Locales())
		}
		dv := ns.Attribute(itemCtx, n, item.Req.ItemToMonitor.AttributeID)
		val.Value = dv
		item.Sub.NotifyChannel <- subscriptionDataChangeNotification(item, val)
	}
}

type eventNotificationDelivery struct {
	sub          *Subscription
	notification subscriptionNotification
}

// EmitEvent queues an OPC UA event for monitored items on sourceNodeID.
//
// The first event publication path treats sourceNodeID as both the event source
// and the event notifier node that clients monitor.
func (s *MonitoredItemService) EmitEvent(ctx context.Context, sourceNodeID *ua.NodeID, event *types.Event) error {
	if sourceNodeID == nil {
		return ua.StatusBadSourceNodeIDInvalid
	}
	if event == nil {
		return ua.StatusBadInvalidArgument
	}

	s.mu.Lock()
	items := s.nodes[sourceNodeID.String()]
	deliveries := make([]eventNotificationDelivery, 0, len(items))
	for _, item := range items {
		if !monitoredItemReportsEvents(item) {
			continue
		}
		if !eventFilterMatches(item.EventFilter, event) {
			continue
		}

		deliveries = append(deliveries, eventNotificationDelivery{
			sub: item.Sub,
			notification: subscriptionEventNotification(item, &ua.EventFieldList{
				ClientHandle: item.Req.RequestedParameters.ClientHandle,
				EventFields:  eventFilterSelectFields(item.EventFilter, event),
			}),
		})
	}
	s.mu.Unlock()

	for _, delivery := range deliveries {
		if delivery.sub == nil || delivery.sub.NotifyChannel == nil || !delivery.notification.valid() {
			continue
		}
		delivery.sub.NotifyChannel <- delivery.notification
	}

	ualog.Debug(ctx, "event queued", ualog.Any("node_id", sourceNodeID), ualog.Int("matches", len(deliveries)))
	return nil
}

func monitoredItemReportsEvents(item *MonitoredItem) bool {
	if item == nil || item.Sub == nil || item.Req == nil || item.Req.RequestedParameters == nil {
		return false
	}
	if item.Kind != monitoredItemKindEvent {
		return false
	}
	return item.Mode == ua.MonitoringModeReporting
}

func (s *MonitoredItemService) NextID() uint32 {
	i := s.previousID.Add(uint32(1))
	if i == 0 {
		i = s.previousID.Add(uint32(1))
	}
	return i
}

type MonitoredItem struct {
	ID  uint32
	Sub *Subscription
	Req *ua.MonitoredItemCreateRequest

	Kind          monitoredItemKind
	EventFilter   *ua.EventFilter
	QueueSize     uint32
	DiscardOldest bool

	//TODO: use this
	Mode ua.MonitoringMode
}

type monitoredItemKind uint8

const (
	monitoredItemKindDataChange monitoredItemKind = iota
	monitoredItemKindEvent
)

func (s *MonitoredItemService) newMonitoredItem(ctx context.Context, sub *Subscription, itemreq *ua.MonitoredItemCreateRequest) (*MonitoredItem, *ua.MonitoredItemCreateResult) {
	if itemreq == nil || itemreq.ItemToMonitor == nil || itemreq.ItemToMonitor.NodeID == nil || itemreq.RequestedParameters == nil {
		return nil, monitoredItemCreateResult(ua.StatusBadInvalidArgument, 0, sub.RevisedPublishingInterval, 0, nil)
	}

	kind := monitoredItemKindDataChange
	queueSize := uint32(1)
	filterResult := ua.NewExtensionObject(nil)
	var eventFilter *ua.EventFilter

	if itemreq.ItemToMonitor.AttributeID == ua.AttributeIDEventNotifier {
		var status ua.StatusCode
		eventFilter, filterResult, status = s.validateEventMonitoredItem(ctx, itemreq)
		if status != ua.StatusOK {
			return nil, monitoredItemCreateResult(status, 0, sub.RevisedPublishingInterval, 0, filterResult)
		}
		kind = monitoredItemKindEvent
		queueSize = reviseMonitoredItemQueueSize(itemreq.RequestedParameters.QueueSize)
	}

	item := &MonitoredItem{
		ID:            s.NextID(),
		Sub:           sub,
		Req:           itemreq,
		Kind:          kind,
		EventFilter:   eventFilter,
		QueueSize:     queueSize,
		DiscardOldest: itemreq.RequestedParameters.DiscardOldest,
		Mode:          itemreq.MonitoringMode,
	}

	return item, monitoredItemCreateResult(ua.StatusOK, item.ID, sub.RevisedPublishingInterval, queueSize, filterResult)
}

func monitoredItemCreateResult(status ua.StatusCode, monitoredItemID uint32, revisedSamplingInterval float64, revisedQueueSize uint32, filterResult *ua.ExtensionObject) *ua.MonitoredItemCreateResult {
	if filterResult == nil {
		filterResult = ua.NewExtensionObject(nil)
	}
	return &ua.MonitoredItemCreateResult{
		StatusCode:              status,
		MonitoredItemID:         monitoredItemID,
		RevisedSamplingInterval: revisedSamplingInterval,
		RevisedQueueSize:        revisedQueueSize,
		FilterResult:            filterResult,
	}
}

func reviseMonitoredItemQueueSize(requested uint32) uint32 {
	if requested == 0 {
		return 1
	}
	return requested
}

func (s *MonitoredItemService) validateEventMonitoredItem(ctx context.Context, itemreq *ua.MonitoredItemCreateRequest) (*ua.EventFilter, *ua.ExtensionObject, ua.StatusCode) {
	eventFilter, status := monitoredItemEventFilter(ctx, itemreq)
	filterResult := newEventFilterResult(eventFilter)

	ualog.Debug(ctx, "event filter decoded",
		ualog.Any("node_id", itemreq.ItemToMonitor.NodeID),
		ualog.Uint32("attribute_id", uint32(itemreq.ItemToMonitor.AttributeID)),
		ualog.Any("status", status),
	)

	if status != ua.StatusOK {
		return nil, filterResult, status
	}

	status = validateEventFilter(ctx, eventFilter, filterResult)
	ualog.Debug(ctx, "event filter validated",
		ualog.Any("node_id", itemreq.ItemToMonitor.NodeID),
		ualog.Int("select_clause_count", len(eventFilter.SelectClauses)),
		ualog.Any("where_clause", eventFilter.WhereClause),
		ualog.Any("status", status),
		ualog.String("filter_result_type", fmt.Sprintf("%T", filterResult.Value)),
		ualog.Any("filter_result", filterResult.Value),
	)

	if status != ua.StatusOK {
		return nil, filterResult, status
	}

	nodeID := itemreq.ItemToMonitor.NodeID
	ns, err := s.backend.Namespace(int(nodeID.Namespace()))
	if err != nil || ns == nil {
		return nil, filterResult, ua.StatusBadNodeIDUnknown
	}
	node := ns.Node(nodeID)
	if node == nil {
		return nil, filterResult, ua.StatusBadNodeIDUnknown
	}
	if node.NodeClass() != ua.NodeClassObject {
		return nil, filterResult, ua.StatusBadNodeClassInvalid
	}
	if !nodeAllowsEventSubscription(ctx, node) {
		return nil, filterResult, ua.StatusBadNotSupported
	}

	return eventFilter, filterResult, ua.StatusOK
}

func monitoredItemEventFilter(ctx context.Context, itemreq *ua.MonitoredItemCreateRequest) (*ua.EventFilter, ua.StatusCode) {
	filterObject := itemreq.RequestedParameters.Filter

	nodeID := itemreq.ItemToMonitor.NodeID
	attrID := itemreq.ItemToMonitor.AttributeID
	clientHandle := itemreq.RequestedParameters.ClientHandle

	if filterObject == nil {
		ualog.Debug(ctx, "monitoring filter",
			ualog.Any("node_id", nodeID),
			ualog.Uint32("attribute_id", uint32(attrID)),
			ualog.Uint32("client_handle", clientHandle),
			ualog.String("filter_type", "<nil>"),
		)
		return nil, ua.StatusBadMonitoredItemFilterInvalid
	}

	ualog.Debug(ctx, "monitoring filter",
		ualog.Any("node_id", nodeID),
		ualog.Uint32("attribute_id", uint32(attrID)),
		ualog.Uint32("client_handle", clientHandle),
		ualog.Uint32("encoding_mask", uint32(filterObject.EncodingMask)),
		ualog.String("filter_value_type", fmt.Sprintf("%T", filterObject.Value)),
		ualog.Any("filter_value", filterObject.Value),
	)

	if filterObject.Value == nil || filterObject.EncodingMask == ua.ExtensionObjectEmpty {
		return nil, ua.StatusBadMonitoredItemFilterInvalid
	}

	switch filter := filterObject.Value.(type) {
	case *ua.EventFilter:
		if filter == nil {
			return nil, ua.StatusBadMonitoredItemFilterInvalid
		}
		return filter, ua.StatusOK
	case ua.EventFilter:
		return &filter, ua.StatusOK
	default:
		return nil, ua.StatusBadMonitoredItemFilterUnsupported
	}
}

func nodeAllowsEventSubscription(ctx context.Context, node types.Node) bool {
	attr, err := node.Attribute(ctx, ua.AttributeIDEventNotifier)
	if err != nil || attr == nil || attr.Value == nil || attr.Value.Value == nil {
		return false
	}
	if attr.Value.Status != ua.StatusOK {
		return false
	}

	notifier, ok := eventNotifierType(attr.Value.Value.Value())
	return ok && notifier&ua.EventNotifierTypeSubscribeToEvents != 0
}

func eventNotifierType(value any) (ua.EventNotifierType, bool) {
	switch v := value.(type) {
	case ua.EventNotifierType:
		return v, true
	case uint8:
		return ua.EventNotifierType(v), true
	case uint16:
		return ua.EventNotifierType(v), true
	case uint32:
		return ua.EventNotifierType(v), true
	case uint64:
		return ua.EventNotifierType(v), true
	case int:
		if v < 0 {
			return ua.EventNotifierTypeNone, false
		}
		return ua.EventNotifierType(v), true
	case int16:
		if v < 0 {
			return ua.EventNotifierTypeNone, false
		}
		return ua.EventNotifierType(v), true
	case int32:
		if v < 0 {
			return ua.EventNotifierTypeNone, false
		}
		return ua.EventNotifierType(v), true
	case int64:
		if v < 0 {
			return ua.EventNotifierTypeNone, false
		}
		return ua.EventNotifierType(v), true
	default:
		return ua.EventNotifierTypeNone, false
	}
}

// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.12.2
func (s *MonitoredItemService) CreateMonitoredItems(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	ctx = ualog.WithAttrs(ctx, newMonitoredItemServiceLogAttribute("create"))
	logServiceRequest(ctx, r)

	req, err := safeReq[*ua.CreateMonitoredItemsRequest](r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	count := len(req.ItemsToCreate)

	res := make([]*ua.MonitoredItemCreateResult, count)

	subID := types.SubscriptionID(req.SubscriptionID)
	ualog.Debug(ctx, "creating monitored items", ualog.Uint32("sub", uint32(subID)))

	sub, ok := s.backend.Subscription(subID)
	if !ok {
		return nil, errors.New("sub doesn't exist")
	}

	sess := s.backend.Session(ctx, req.RequestHeader)
	if sess == nil || sub.session == nil {
		return nil, ua.StatusBadSessionIDInvalid
	}
	if !sub.session.IsSameAs(sess) {
		return nil, ua.StatusBadSessionIDInvalid
	}

	for i := range req.ItemsToCreate {
		itemreq := req.ItemsToCreate[i]
		item, result := s.newMonitoredItem(ctx, sub, itemreq)

		ualog.Debug(ctx, "create monitored item result",
			ualog.Int("index", i),
			ualog.Any("node_id", itemreq.ItemToMonitor.NodeID),
			ualog.Uint32("attribute_id", uint32(itemreq.ItemToMonitor.AttributeID)),
			ualog.Uint32("client_handle", itemreq.RequestedParameters.ClientHandle),
			ualog.Any("status", result.StatusCode),
			ualog.Uint32("monitored_item_id", result.MonitoredItemID),
			ualog.String("revised_sampling_interval", fmt.Sprintf("%0.2f", result.RevisedSamplingInterval)),
			ualog.Uint32("revised_queue_size", result.RevisedQueueSize),
			ualog.String("filter_result_type", fmt.Sprintf("%T", result.FilterResult.Value)),
			ualog.Any("filter_result", result.FilterResult.Value),
		)

		res[i] = result
		if item == nil {
			continue
		}
		nodeid := item.Req.ItemToMonitor.NodeID

		// book keeping of the new item
		s.items[item.ID] = item
		list, ok := s.nodes[item.Req.ItemToMonitor.NodeID.String()]
		if !ok {
			list = make([]*MonitoredItem, 0, 1)
		}
		s.nodes[item.Req.ItemToMonitor.NodeID.String()] = append(list, item)

		list, ok = s.subs[item.Sub.ID]
		if !ok {
			list = make([]*MonitoredItem, 0, 1)
		}
		s.subs[item.Sub.ID] = append(list, item)

		ualog.Debug(ctx, "adding monitored item to subscription",
			ualog.Any("node_id", nodeid),
			ualog.Uint32("sub", uint32(subID)),
			ualog.Uint32("item_id", item.ID),
			ualog.Uint32("client", itemreq.RequestedParameters.ClientHandle),
		)

		// do an initial update for data-change nodeids in the background.
		// These lock the mutex so we can't do them inline here.
		// This will cause them to happen once we unlock.
		if item.Kind == monitoredItemKindDataChange {
			go s.ChangeNotification(ctx, nodeid)
		}
	}

	resp := &ua.CreateMonitoredItemsResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		Results:         res,                    // []StatusCode
		DiagnosticInfos: []*ua.DiagnosticInfo{}, // []*DiagnosticInfo
	}

	return resp, nil
}

// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.12.3
func (s *MonitoredItemService) ModifyMonitoredItems(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	ctx = ualog.WithAttrs(ctx, newMonitoredItemServiceLogAttribute("modify"))
	logServiceRequest(ctx, r)

	req, err := safeReq[*ua.ModifyMonitoredItemsRequest](r)
	if err != nil {
		return nil, err
	}

	return serviceUnsupported(req.RequestHeader), nil
}

// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.12.4
func (s *MonitoredItemService) SetMonitoringMode(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	ctx = ualog.WithAttrs(ctx, newMonitoredItemServiceLogAttribute("set monitoring mode"))
	logServiceRequest(ctx, r)

	req, err := safeReq[*ua.SetMonitoringModeRequest](r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	results := make([]ua.StatusCode, len(req.MonitoredItemIDs))

	sess := s.backend.Session(ctx, req.RequestHeader)
	if sess == nil {
		for i := range results {
			results[i] = ua.StatusBadSessionIDInvalid
		}
		return &ua.SetMonitoringModeResponse{
			ResponseHeader: &ua.ResponseHeader{
				Timestamp:          time.Now(),
				RequestHandle:      req.RequestHeader.RequestHandle,
				ServiceResult:      ua.StatusOK,
				ServiceDiagnostics: &ua.DiagnosticInfo{},
				StringTable:        []string{},
				AdditionalHeader:   ua.NewExtensionObject(nil),
			},
			Results:         results,
			DiagnosticInfos: []*ua.DiagnosticInfo{},
		}, nil
	}

	for i := range req.MonitoredItemIDs {
		id := req.MonitoredItemIDs[i]
		item, ok := s.items[id]

		if !ok {
			results[i] = ua.StatusBadMonitoredItemIDInvalid
			continue
		}

		if !item.Sub.session.IsSameAs(sess) {
			results[i] = ua.StatusBadSessionIDInvalid
			continue
		}

		item.Mode = req.MonitoringMode
		results[i] = ua.StatusOK
	}

	return &ua.SetMonitoringModeResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		Results:         results,
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}, nil
}

// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.12.5
func (s *MonitoredItemService) SetTriggering(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	ctx = ualog.WithAttrs(ctx, newMonitoredItemServiceLogAttribute("set triggering"))
	logServiceRequest(ctx, r)

	req, err := safeReq[*ua.SetTriggeringRequest](r)
	if err != nil {
		return nil, err
	}

	return serviceUnsupported(req.RequestHeader), nil
}

// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.12.6
func (s *MonitoredItemService) DeleteMonitoredItems(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	ctx = ualog.WithAttrs(ctx, newMonitoredItemServiceLogAttribute("delete"))
	logServiceRequest(ctx, r)

	req, err := safeReq[*ua.DeleteMonitoredItemsRequest](r)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	sess := s.backend.Session(ctx, req.RequestHeader)

	results := make([]ua.StatusCode, len(req.MonitoredItemIDs))
	if sess == nil {
		for i := range results {
			results[i] = ua.StatusBadSessionIDInvalid
		}
		return &ua.DeleteMonitoredItemsResponse{
			ResponseHeader: &ua.ResponseHeader{
				Timestamp:          time.Now(),
				RequestHandle:      req.RequestHeader.RequestHandle,
				ServiceResult:      ua.StatusOK,
				ServiceDiagnostics: &ua.DiagnosticInfo{},
				StringTable:        []string{},
				AdditionalHeader:   ua.NewExtensionObject(nil),
			},
			Results:         results,
			DiagnosticInfos: []*ua.DiagnosticInfo{},
		}, nil
	}
	for i := range req.MonitoredItemIDs {
		id := req.MonitoredItemIDs[i]
		item, ok := s.items[id]
		if !ok {
			results[i] = ua.StatusBadMonitoredItemIDInvalid
			continue
		}

		if !item.Sub.session.IsSameAs(sess) {
			results[i] = ua.StatusBadSessionIDInvalid
			continue
		}

		// this function gets the lock so we need to do it in the background so it can happen after our lock is released.
		go s.DeleteMonitoredItem(id)
		results[i] = ua.StatusOK
	}

	response := &ua.DeleteMonitoredItemsResponse{
		ResponseHeader: &ua.ResponseHeader{
			Timestamp:          time.Now(),
			RequestHandle:      req.RequestHeader.RequestHandle,
			ServiceResult:      ua.StatusOK,
			ServiceDiagnostics: &ua.DiagnosticInfo{},
			StringTable:        []string{},
			AdditionalHeader:   ua.NewExtensionObject(nil),
		},
		Results:         results,
		DiagnosticInfos: []*ua.DiagnosticInfo{},
	}
	return response, nil
}
