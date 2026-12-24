package wiredin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"strings"
	"time"
)

// The JSON mirrors of HTTPStack. Enums are snake_case names, a zero enum is left out, and
// durations are whole milliseconds under keys ending in _ms.
type (
	httpJSON struct {
		H1   h1JSON   `json:"h1"`
		H2   *h2JSON  `json:"h2,omitempty"`
		Conn connJSON `json:"conn"`
	}

	h1JSON struct {
		Version   string      `json:"version,omitempty"`
		Headers   []fieldJSON `json:"headers,omitempty"`
		Case      string      `json:"case,omitempty"`
		BodyWrite string      `json:"body_write,omitempty"`
		Connect   []fieldJSON `json:"connect,omitempty"`
	}

	fieldJSON struct {
		Name     string `json:"name,omitempty"`
		Value    string `json:"value,omitempty"`
		Kind     string `json:"kind"`
		Pin      bool   `json:"pin,omitempty"`
		OnCaller string `json:"on_caller,omitempty"`
	}

	connJSON struct {
		IdleTimeoutMS  int64      `json:"idle_timeout_ms,omitempty"`
		IdleCheck      string     `json:"idle_check,omitempty"`
		TCPKeepAliveMS int64      `json:"tcp_keep_alive_ms,omitempty"`
		Retry          *retryJSON `json:"retry,omitempty"`
	}

	retryJSON struct {
		MaxAttempts     int         `json:"max_attempts,omitempty"`
		H1Stale         *resendJSON `json:"h1_stale,omitempty"`
		H2Stale         *resendJSON `json:"h2_stale,omitempty"`
		H1New           *resendJSON `json:"h1_new,omitempty"`
		H2New           *resendJSON `json:"h2_new,omitempty"`
		H2Reset         *resendJSON `json:"h2_reset,omitempty"`
		ConnError       *resendJSON `json:"conn_error,omitempty"`
		ConnErrorCauses []string    `json:"conn_error_causes,omitempty"`
		RefusedMax      int         `json:"refused_max,omitempty"`
		RefusedLimit    int         `json:"refused_limit,omitempty"`
	}

	resendJSON struct {
		Mode    string `json:"mode"`
		Max     int    `json:"max,omitempty"`
		EOFOnly bool   `json:"eof_only,omitempty"`
	}

	h2JSON struct {
		Settings              []settingJSON       `json:"settings,omitempty"`
		ConnWindowIncrement   uint32              `json:"conn_window_increment,omitempty"`
		StreamWindowIncrement uint32              `json:"stream_window_increment,omitempty"`
		StreamWindowSize      uint32              `json:"stream_window_size,omitempty"`
		PriorityFrames        []priorityFrameJSON `json:"priority_frames,omitempty"`
		FirstStreamID         uint32              `json:"first_stream_id,omitempty"`
		PseudoOrder           []string            `json:"pseudo_order"`
		Priority              *priorityJSON       `json:"priority,omitempty"`
		Headers               []fieldJSON         `json:"headers,omitempty"`
		HPACK                 hpackJSON           `json:"hpack"`
		Start                 string              `json:"start,omitempty"`
		Writes                *writesJSON         `json:"writes,omitempty"`
		EndStreamAlone        bool                `json:"end_stream_alone,omitempty"`
		Flow                  *flowJSON           `json:"flow,omitempty"`
		Ping                  *pingJSON           `json:"ping,omitempty"`
		GoAway                *goAwayJSON         `json:"goaway,omitempty"`
		Refused               string              `json:"refused,omitempty"`
		NoSettings            string              `json:"no_settings,omitempty"`
		Idle                  *h2IdleJSON         `json:"idle,omitempty"`
	}

	h2IdleJSON struct {
		TimeoutMS      int64 `json:"timeout_ms,omitempty"`
		NoTimeout      bool  `json:"no_timeout,omitempty"`
		TCPKeepAliveMS int64 `json:"tcp_keep_alive_ms,omitempty"`
		PingMS         int64 `json:"ping_ms,omitempty"`
		PingTimeoutMS  int64 `json:"ping_timeout_ms,omitempty"`
	}

	settingJSON struct {
		ID    string `json:"id"`
		Value uint32 `json:"value"`
	}

	priorityJSON struct {
		StreamDep uint32 `json:"stream_dep,omitempty"`
		Exclusive bool   `json:"exclusive,omitempty"`
		Weight    uint8  `json:"weight,omitempty"`
	}

	priorityFrameJSON struct {
		StreamID uint32       `json:"stream_id"`
		Priority priorityJSON `json:"priority"`
	}

	hpackJSON struct {
		Huffman      string   `json:"huffman"`
		IndexStatic  [][]int  `json:"index_static,omitempty"` // runs of [first, last]
		Insert       string   `json:"insert"`
		Never        []string `json:"never,omitempty"`
		NoIndex      []string `json:"no_index,omitempty"`
		MaxTableSize uint32   `json:"max_table_size,omitempty"`
		Literal      string   `json:"literal,omitempty"`

		AnnounceUnchanged bool `json:"announce_unchanged,omitempty"`
	}

	writesJSON struct {
		RequestWithPreface bool   `json:"request_with_preface,omitempty"`
		HeadersWithBody    bool   `json:"headers_with_body,omitempty"`
		Data               string `json:"data,omitempty"`
		ControlRecords     bool   `json:"control_records,omitempty"`
	}

	flowJSON struct {
		UpdateDivisor uint32      `json:"update_divisor,omitempty"`
		Growth        *growthJSON `json:"growth,omitempty"`
	}

	growthJSON struct {
		Max uint32 `json:"max"`
	}

	pingJSON struct {
		Burst             int    `json:"burst,omitempty"`
		IntervalMS        int64  `json:"interval_ms"`
		Payload           string `json:"payload"`
		CarryWindowUpdate bool   `json:"carry_window_update,omitempty"`
	}

	goAwayJSON struct {
		Drain         string     `json:"drain,omitempty"`
		OnError       string     `json:"on_error,omitempty"`
		OnClose       string     `json:"on_close,omitempty"`
		CloseDebug    string     `json:"close_debug,omitempty"`
		ErrorNoNotify bool       `json:"error_no_notify,omitempty"`
		Rules         []ruleJSON `json:"rules,omitempty"`
	}

	ruleJSON struct {
		Cause  string `json:"cause"`
		Action string `json:"action,omitempty"`
		Code   string `json:"code,omitempty"`
		Debug  string `json:"debug,omitempty"`
	}
)

// enumNames names an enum's values; index i names the value i+first.
type enumNames[T ~int] struct {
	what  string
	first T
	names []string
}

var (
	_h1VersionNames = enumNames[H1Version]{
		what: "HTTP/1 version", first: H1Version11,
		names: []string{"1.1", "1.0"},
	}
	_headerCaseNames = enumNames[HeaderCase]{
		what: "header case", first: CaseAsGiven,
		names: []string{"as_given", "title"},
	}
	_bodyWriteNames = enumNames[BodyWrite]{
		what: "body write", first: BodyWithHead,
		names: []string{"with_head", "apart", "record_apart"},
	}
	_fieldKindNames = enumNames[FieldKind]{
		what: "field kind", first: FieldCaller,
		names: []string{"caller", "computed", "default"},
	}
	_callerValueNames = enumNames[CallerValue]{
		what: "caller value", first: CallerKeep,
		names: []string{"keep", "override", "append"},
	}
	_idleCheckNames = enumNames[IdleCheck]{
		what: "idle check", first: IdleOnTimer,
		names: []string{"timer", "socket_request", "request"},
	}
	_retryNames = enumNames[RetryMode]{
		what: "retry mode", first: RetryNone,
		names: []string{"none", "unanswered", "safe", "no_body"},
	}
	_dataWriteNames = enumNames[DataWrite]{
		what: "data write", first: DataAtOnce,
		names: []string{"at_once", "buffered", "filled"},
	}
	_causeNames = enumNames[ConnErrorCause]{
		what: "connection error cause", first: CauseFrameSize,
		names: []string{
			"frame_size", "ping_size", "data_too_large", "frame_too_large", "data_stream_id",
			"headers_stream_id", "settings_stream_id", "ping_stream_id", "window_increment",
			"padding", "malformed_frame", "header_block", "continuation", "hpack_index",
			"hpack_table_size", "hpack_truncated", "compression", "preface", "push_enabled",
			"push_setting", "window_setting", "frame_size_setting", "conn_window",
			"stream_window", "conn_data", "push",
		},
	}
	_ruleActionNames = enumNames[RuleAction]{
		what: "rule action", first: RuleDefault,
		names: []string{"default", "ignore", "fatal"},
	}
	_pseudoNames = enumNames[PseudoHeader]{
		what: "pseudo-header", first: PseudoMethod,
		names: []string{":method", ":authority", ":scheme", ":path"},
	}
	_startNames = enumNames[StartMode]{
		what: "start mode", first: StartImmediately,
		names: []string{"immediately", "after_settings"},
	}
	_huffmanNames = enumNames[Huffman]{
		what: "huffman mode", first: HuffmanNever,
		names: []string{"never", "shorter", "always"},
	}
	_insertNames = enumNames[Insert]{
		what: "insert mode", first: InsertNone,
		names: []string{"none", "regular", "all"},
	}
	_literalNames = enumNames[LiteralName]{
		what: "literal name", first: NameMatching,
		names: []string{"matching", "first", "last"},
	}
	_payloadNames = enumNames[PingPayload]{
		what: "ping payload", first: PayloadCountDown,
		names: []string{"count_down", "zero"},
	}
	_drainNames = enumNames[DrainMode]{
		what: "drain mode", first: DrainUntilIdle,
		names: []string{"until_idle", "close", "until_next_request"},
	}
	_errorActionNames = enumNames[ErrorAction]{
		what: "error action", first: ErrorClose,
		names: []string{"close", "goaway_and_resets", "goaway"},
	}
	_closeActionNames = enumNames[CloseAction]{
		what: "close action", first: CloseQuiet,
		names: []string{"quiet", "goaway", "goaway_always"},
	}
	_refusalNames = enumNames[RefusalMode]{
		what: "refusal mode", first: RefusalKeepOffering,
		names: []string{"keep_offering", "no_alpn", "h1_only"},
	}
	_settingNames = map[H2SettingID]string{
		SettingHeaderTableSize:       "HEADER_TABLE_SIZE",
		SettingEnablePush:            "ENABLE_PUSH",
		SettingMaxConcurrentStreams:  "MAX_CONCURRENT_STREAMS",
		SettingInitialWindowSize:     "INITIAL_WINDOW_SIZE",
		SettingMaxFrameSize:          "MAX_FRAME_SIZE",
		SettingMaxHeaderListSize:     "MAX_HEADER_LIST_SIZE",
		SettingEnableConnectProtocol: "ENABLE_CONNECT_PROTOCOL",
		SettingNoRFC7540Priorities:   "NO_RFC7540_PRIORITIES",
	}
)

// name returns v's name, or "" for the zero value, which the JSON leaves out. The stack was
// validated, so v is in range.
func (e enumNames[T]) name(v T) string {
	if v == 0 {
		return ""
	}
	return e.names[v-e.first]
}

// value returns the value name names; "" is the zero value.
func (e enumNames[T]) value(name string) (T, error) {
	if name == "" {
		return 0, nil
	}
	for i, n := range e.names {
		if n == name {
			return e.first + T(i), nil
		}
	}
	return 0, fmt.Errorf("unknown %s %q", e.what, name)
}

func settingName(id H2SettingID) string {
	if n, ok := _settingNames[id]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", uint16(id))
}

func settingID(name string) (H2SettingID, error) {
	for id, n := range _settingNames {
		if n == name {
			return id, nil
		}
	}
	if h, ok := strings.CutPrefix(name, "0x"); ok && len(h) == 4 {
		if v, err := strconv.ParseUint(h, 16, 16); err == nil {
			return H2SettingID(v), nil
		}
	}
	return 0, fmt.Errorf("unknown setting %q", name)
}

// errorCodeName names c as RFC 9113 does, or as 0x and eight hex digits; "" for 0, which
// the JSON leaves out.
func errorCodeName(c H2ErrorCode) string {
	switch {
	case c == 0:
		return ""
	case int(c) < len(_h2ErrorCodeNames):
		return _h2ErrorCodeNames[c]
	}
	return fmt.Sprintf("0x%08x", uint32(c))
}

func errorCode(name string) (H2ErrorCode, error) {
	if name == "" {
		return 0, nil
	}
	for c, n := range _h2ErrorCodeNames {
		if n == name {
			return H2ErrorCode(c), nil
		}
	}
	if h, ok := strings.CutPrefix(name, "0x"); ok && len(h) == 8 {
		if v, err := strconv.ParseUint(h, 16, 32); err == nil {
			return H2ErrorCode(v), nil
		}
	}
	return 0, fmt.Errorf("unknown error code %q", name)
}

// staticRuns writes s as its runs of consecutive indexes, each [first, last].
func staticRuns(s StaticSet) [][]int {
	var runs [][]int
	for i := 1; i <= _staticTableLen; i++ {
		if !s.Has(i) {
			continue
		}
		if n := len(runs); n > 0 && runs[n-1][1] == i-1 {
			runs[n-1][1] = i
			continue
		}
		runs = append(runs, []int{i, i})
	}
	return runs
}

func staticSet(runs [][]int) (StaticSet, error) {
	var s StaticSet
	for _, r := range runs {
		if len(r) != 2 || r[0] < 1 || r[0] > r[1] || r[1] > _staticTableLen {
			return 0, fmt.Errorf("index_static run %v is not [first, last] within 1..61", r)
		}
		s |= StaticSpan(r[0], r[1])
	}
	return s, nil
}

func resendToJSON(r Resend) *resendJSON {
	if r == (Resend{}) {
		return nil
	}
	return &resendJSON{Mode: _retryNames.name(r.Mode), Max: r.Max, EOFOnly: r.EOFOnly}
}

func (r *resendJSON) resend() (Resend, error) {
	if r == nil {
		return Resend{}, nil
	}
	mode, err := _retryNames.value(r.Mode)
	return Resend{Mode: mode, Max: r.Max, EOFOnly: r.EOFOnly}, err
}

func retryToJSON(p RetryPolicy) *retryJSON {
	out := retryJSON{
		MaxAttempts:  p.MaxAttempts,
		H1Stale:      resendToJSON(p.H1Stale),
		H2Stale:      resendToJSON(p.H2Stale),
		H1New:        resendToJSON(p.H1New),
		H2New:        resendToJSON(p.H2New),
		H2Reset:      resendToJSON(p.H2Reset),
		ConnError:    resendToJSON(p.ConnError),
		RefusedMax:   p.RefusedMax,
		RefusedLimit: p.RefusedLimit,
	}
	for _, c := range p.ConnErrorCauses {
		out.ConnErrorCauses = append(out.ConnErrorCauses, _causeNames.name(c))
	}
	if reflect.DeepEqual(out, retryJSON{}) {
		return nil
	}
	return &out
}

func (in *retryJSON) policy() (RetryPolicy, error) {
	if in == nil {
		return RetryPolicy{}, nil
	}
	p := RetryPolicy{
		MaxAttempts:  in.MaxAttempts,
		RefusedMax:   in.RefusedMax,
		RefusedLimit: in.RefusedLimit,
	}
	for _, r := range []struct {
		dst *Resend
		src *resendJSON
	}{
		{&p.H1Stale, in.H1Stale},
		{&p.H2Stale, in.H2Stale},
		{&p.H1New, in.H1New},
		{&p.H2New, in.H2New},
		{&p.H2Reset, in.H2Reset},
		{&p.ConnError, in.ConnError},
	} {
		var err error
		if *r.dst, err = r.src.resend(); err != nil {
			return RetryPolicy{}, err
		}
	}
	for _, name := range in.ConnErrorCauses {
		c, err := _causeNames.value(name)
		if err != nil {
			return RetryPolicy{}, err
		}
		p.ConnErrorCauses = append(p.ConnErrorCauses, c)
	}
	return p, nil
}

func millis(d time.Duration, what string) (int64, error) {
	if d%time.Millisecond != 0 {
		return 0, fmt.Errorf("%s %v is not a whole number of milliseconds", what, d)
	}
	return d.Milliseconds(), nil
}

func duration(ms int64, what string) (time.Duration, error) {
	if ms > math.MaxInt64/int64(time.Millisecond) || ms < math.MinInt64/int64(time.Millisecond) {
		return 0, fmt.Errorf("%s %d ms overflows a duration", what, ms)
	}
	return time.Duration(ms) * time.Millisecond, nil
}

// marshalHTTP writes s as a built-in's name when it equals one, and otherwise as an object.
func marshalHTTP(s HTTPStack) (json.RawMessage, error) {
	if name, ok := httpStackName(s); ok {
		return json.Marshal(name)
	}
	return marshalHTTPObject(s)
}

func marshalHTTPObject(s HTTPStack) (json.RawMessage, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	out, err := httpToJSON(s)
	if err != nil {
		return nil, fmt.Errorf("wiredin: http: %w", err)
	}
	return json.Marshal(out)
}

func httpToJSON(s HTTPStack) (httpJSON, error) {
	idle, err := millis(s.Conn.IdleTimeout, "idle timeout")
	if err != nil {
		return httpJSON{}, err
	}
	keepAlive, err := millis(s.Conn.TCPKeepAlive, "TCP keep-alive")
	if err != nil {
		return httpJSON{}, err
	}
	out := httpJSON{
		H1: h1JSON{
			Version:   _h1VersionNames.name(s.H1.Version),
			Headers:   templateToJSON(s.H1.Headers),
			Case:      _headerCaseNames.name(s.H1.Case),
			BodyWrite: _bodyWriteNames.name(s.H1.BodyWrite),
			Connect:   templateToJSON(s.H1.Connect),
		},
		Conn: connJSON{
			IdleTimeoutMS:  idle,
			IdleCheck:      _idleCheckNames.name(s.Conn.IdleCheck),
			TCPKeepAliveMS: keepAlive,
			Retry:          retryToJSON(s.Conn.Retry),
		},
	}
	if s.H2 != nil {
		if out.H2, err = h2ToJSON(s.H2); err != nil {
			return httpJSON{}, err
		}
	}
	return out, nil
}

func templateToJSON(t HeaderTemplate) []fieldJSON {
	var out []fieldJSON
	for _, f := range t {
		out = append(out, fieldJSON{
			Name:     f.Name,
			Value:    f.Value,
			Kind:     _fieldKindNames.name(f.Kind),
			Pin:      f.Pin,
			OnCaller: _callerValueNames.name(f.OnCaller),
		})
	}
	return out
}

func h2ToJSON(h *H2Stack) (*h2JSON, error) {
	out := &h2JSON{
		ConnWindowIncrement:   h.ConnWindowIncrement,
		StreamWindowIncrement: h.StreamWindowIncrement,
		StreamWindowSize:      h.StreamWindowSize,
		FirstStreamID:         h.FirstStreamID,
		Priority:              priorityToJSON(h.Priority),
		Headers:               templateToJSON(h.Headers),
		HPACK: hpackJSON{
			Huffman:      _huffmanNames.name(h.HPACK.Huffman),
			IndexStatic:  staticRuns(h.HPACK.IndexStatic),
			Insert:       _insertNames.name(h.HPACK.Insert),
			Never:        h.HPACK.Never,
			NoIndex:      h.HPACK.NoIndex,
			MaxTableSize: h.HPACK.MaxTableSize,
			Literal:      _literalNames.name(h.HPACK.Literal),

			AnnounceUnchanged: h.HPACK.AnnounceUnchanged,
		},
		Start:          _startNames.name(h.Start),
		EndStreamAlone: h.EndStreamAlone,
		Refused:        _refusalNames.name(h.Refused),
		NoSettings:     _refusalNames.name(h.NoSettings),
	}
	for _, s := range h.Settings {
		out.Settings = append(out.Settings, settingJSON{ID: settingName(s.ID), Value: s.Value})
	}
	for _, p := range h.PriorityFrames {
		out.PriorityFrames = append(out.PriorityFrames, priorityFrameJSON{
			StreamID: p.StreamID,
			Priority: *priorityToJSON(&p.Priority),
		})
	}
	for _, p := range h.PseudoOrder {
		out.PseudoOrder = append(out.PseudoOrder, _pseudoNames.name(p))
	}
	if w := h.Writes; w != (H2Writes{}) {
		out.Writes = &writesJSON{
			RequestWithPreface: w.RequestWithPreface,
			HeadersWithBody:    w.HeadersWithBody,
			Data:               _dataWriteNames.name(w.Data),
			ControlRecords:     w.ControlRecords,
		}
	}
	if h.Flow.UpdateDivisor != 0 || h.Flow.Growth != nil {
		out.Flow = &flowJSON{UpdateDivisor: h.Flow.UpdateDivisor}
		if g := h.Flow.Growth; g != nil {
			out.Flow.Growth = &growthJSON{Max: g.Max}
		}
	}
	if p := h.Ping; p != nil {
		interval, err := millis(p.Interval, "ping interval")
		if err != nil {
			return nil, err
		}
		out.Ping = &pingJSON{
			Burst:             p.Burst,
			IntervalMS:        interval,
			Payload:           _payloadNames.name(p.Payload),
			CarryWindowUpdate: p.CarryWindowUpdate,
		}
	}
	if i := h.Idle; i != nil {
		out.Idle = &h2IdleJSON{NoTimeout: i.NoTimeout}
		for _, d := range []struct {
			dst  *int64
			d    time.Duration
			what string
		}{
			{&out.Idle.TimeoutMS, i.Timeout, "h2 idle timeout"},
			{&out.Idle.TCPKeepAliveMS, i.TCPKeepAlive, "h2 TCP keep-alive"},
			{&out.Idle.PingMS, i.Ping, "h2 idle ping"},
			{&out.Idle.PingTimeoutMS, i.PingTimeout, "h2 idle ping timeout"},
		} {
			ms, err := millis(d.d, d.what)
			if err != nil {
				return nil, err
			}
			*d.dst = ms
		}
	}
	if g := h.GoAway; !reflect.DeepEqual(g, GoAwayPolicy{}) {
		out.GoAway = &goAwayJSON{
			Drain:         _drainNames.name(g.Drain),
			OnError:       _errorActionNames.name(g.OnError),
			OnClose:       _closeActionNames.name(g.OnClose),
			CloseDebug:    g.CloseDebug,
			ErrorNoNotify: g.ErrorNoNotify,
		}
		for _, r := range g.Rules {
			out.GoAway.Rules = append(out.GoAway.Rules, ruleJSON{
				Cause:  _causeNames.name(r.Cause),
				Action: _ruleActionNames.name(r.Action),
				Code:   errorCodeName(r.Code),
				Debug:  r.Debug,
			})
		}
	}
	return out, nil
}

func priorityToJSON(p *H2Priority) *priorityJSON {
	if p == nil {
		return nil
	}
	return &priorityJSON{StreamDep: p.StreamDep, Exclusive: p.Exclusive, Weight: p.Weight}
}

// unmarshalHTTP reads a built-in's name or an object, and returns the stack and the name.
func unmarshalHTTP(b json.RawMessage) (HTTPStack, string, error) {
	var name string
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte(`"`)) {
		if err := json.Unmarshal(b, &name); err != nil {
			return HTTPStack{}, "", fmt.Errorf("wiredin: profile JSON http: %w", err)
		}
		s, ok := HTTPStackByName(name)
		if !ok {
			err := fmt.Errorf("wiredin: profile JSON: unknown http stack %q", name)
			return HTTPStack{}, "", err
		}
		return s, name, nil
	}
	var in httpJSON
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil {
		return HTTPStack{}, "", fmt.Errorf("wiredin: profile JSON http: %w", err)
	}
	s, err := in.stack()
	if err != nil {
		return HTTPStack{}, "", fmt.Errorf("wiredin: profile JSON http: %w", err)
	}
	if err := s.Validate(); err != nil {
		return HTTPStack{}, "", err
	}
	return s, "", nil
}

func (in httpJSON) stack() (HTTPStack, error) {
	var s HTTPStack
	var err error
	if s.H1.Version, err = _h1VersionNames.value(in.H1.Version); err != nil {
		return s, err
	}
	if s.H1.Headers, err = templateFromJSON(in.H1.Headers); err != nil {
		return s, err
	}
	if s.H1.Case, err = _headerCaseNames.value(in.H1.Case); err != nil {
		return s, err
	}
	if s.H1.BodyWrite, err = _bodyWriteNames.value(in.H1.BodyWrite); err != nil {
		return s, err
	}
	if s.H1.Connect, err = templateFromJSON(in.H1.Connect); err != nil {
		return s, err
	}
	if s.Conn.IdleTimeout, err = duration(in.Conn.IdleTimeoutMS, "idle timeout"); err != nil {
		return s, err
	}
	if s.Conn.IdleCheck, err = _idleCheckNames.value(in.Conn.IdleCheck); err != nil {
		return s, err
	}
	if s.Conn.TCPKeepAlive, err = duration(in.Conn.TCPKeepAliveMS, "TCP keep-alive"); err != nil {
		return s, err
	}
	if s.Conn.Retry, err = in.Conn.Retry.policy(); err != nil {
		return s, err
	}
	if in.H2 != nil {
		if s.H2, err = in.H2.stack(); err != nil {
			return s, err
		}
	}
	return s, nil
}

func templateFromJSON(in []fieldJSON) (HeaderTemplate, error) {
	var out HeaderTemplate
	for _, f := range in {
		kind, err := _fieldKindNames.value(f.Kind)
		if err != nil {
			return nil, err
		}
		onCaller, err := _callerValueNames.value(f.OnCaller)
		if err != nil {
			return nil, err
		}
		out = append(out, TemplateField{
			Name: f.Name, Value: f.Value, Kind: kind, Pin: f.Pin, OnCaller: onCaller,
		})
	}
	return out, nil
}

func (in *h2JSON) stack() (*H2Stack, error) {
	h := &H2Stack{
		ConnWindowIncrement:   in.ConnWindowIncrement,
		StreamWindowIncrement: in.StreamWindowIncrement,
		StreamWindowSize:      in.StreamWindowSize,
		FirstStreamID:         in.FirstStreamID,
		Priority:              in.Priority.priority(),
		HPACK: HPACKPolicy{
			Never:             in.HPACK.Never,
			NoIndex:           in.HPACK.NoIndex,
			MaxTableSize:      in.HPACK.MaxTableSize,
			AnnounceUnchanged: in.HPACK.AnnounceUnchanged,
		},
		EndStreamAlone: in.EndStreamAlone,
	}
	var err error
	for _, s := range in.Settings {
		id, err := settingID(s.ID)
		if err != nil {
			return nil, err
		}
		h.Settings = append(h.Settings, H2Setting{ID: id, Value: s.Value})
	}
	for _, p := range in.PriorityFrames {
		h.PriorityFrames = append(h.PriorityFrames, H2PriorityFrame{
			StreamID: p.StreamID,
			Priority: *p.Priority.priority(),
		})
	}
	if len(in.PseudoOrder) != len(h.PseudoOrder) {
		return nil, fmt.Errorf("pseudo_order has %d entries, want 4", len(in.PseudoOrder))
	}
	for i, n := range in.PseudoOrder {
		if h.PseudoOrder[i], err = _pseudoNames.value(n); err != nil {
			return nil, err
		}
	}
	if h.Headers, err = templateFromJSON(in.Headers); err != nil {
		return nil, err
	}
	if h.HPACK.Huffman, err = _huffmanNames.value(in.HPACK.Huffman); err != nil {
		return nil, err
	}
	if h.HPACK.Insert, err = _insertNames.value(in.HPACK.Insert); err != nil {
		return nil, err
	}
	if h.HPACK.Literal, err = _literalNames.value(in.HPACK.Literal); err != nil {
		return nil, err
	}
	if h.HPACK.IndexStatic, err = staticSet(in.HPACK.IndexStatic); err != nil {
		return nil, err
	}
	if h.Start, err = _startNames.value(in.Start); err != nil {
		return nil, err
	}
	if w := in.Writes; w != nil {
		h.Writes = H2Writes{
			RequestWithPreface: w.RequestWithPreface,
			HeadersWithBody:    w.HeadersWithBody,
			ControlRecords:     w.ControlRecords,
		}
		if h.Writes.Data, err = _dataWriteNames.value(w.Data); err != nil {
			return nil, err
		}
	}
	if i := in.Idle; i != nil {
		h.Idle = &H2Idle{NoTimeout: i.NoTimeout}
		for _, d := range []struct {
			dst  *time.Duration
			ms   int64
			what string
		}{
			{&h.Idle.Timeout, i.TimeoutMS, "h2 idle timeout"},
			{&h.Idle.TCPKeepAlive, i.TCPKeepAliveMS, "h2 TCP keep-alive"},
			{&h.Idle.Ping, i.PingMS, "h2 idle ping"},
			{&h.Idle.PingTimeout, i.PingTimeoutMS, "h2 idle ping timeout"},
		} {
			if *d.dst, err = duration(d.ms, d.what); err != nil {
				return nil, err
			}
		}
	}
	if in.Flow != nil {
		h.Flow.UpdateDivisor = in.Flow.UpdateDivisor
		if g := in.Flow.Growth; g != nil {
			h.Flow.Growth = &WindowGrowth{Max: g.Max}
		}
	}
	if p := in.Ping; p != nil {
		h.Ping = &RTTProbe{Burst: p.Burst, CarryWindowUpdate: p.CarryWindowUpdate}
		if h.Ping.Interval, err = duration(p.IntervalMS, "ping interval"); err != nil {
			return nil, err
		}
		if h.Ping.Payload, err = _payloadNames.value(p.Payload); err != nil {
			return nil, err
		}
	}
	if g := in.GoAway; g != nil {
		h.GoAway.CloseDebug, h.GoAway.ErrorNoNotify = g.CloseDebug, g.ErrorNoNotify
		if h.GoAway.Drain, err = _drainNames.value(g.Drain); err != nil {
			return nil, err
		}
		if h.GoAway.OnError, err = _errorActionNames.value(g.OnError); err != nil {
			return nil, err
		}
		if h.GoAway.OnClose, err = _closeActionNames.value(g.OnClose); err != nil {
			return nil, err
		}
		for _, r := range g.Rules {
			rule := ErrorRule{Debug: r.Debug}
			if rule.Cause, err = _causeNames.value(r.Cause); err != nil {
				return nil, err
			}
			if rule.Action, err = _ruleActionNames.value(r.Action); err != nil {
				return nil, err
			}
			if rule.Code, err = errorCode(r.Code); err != nil {
				return nil, err
			}
			h.GoAway.Rules = append(h.GoAway.Rules, rule)
		}
	}
	if h.Refused, err = _refusalNames.value(in.Refused); err != nil {
		return nil, err
	}
	if h.NoSettings, err = _refusalNames.value(in.NoSettings); err != nil {
		return nil, err
	}
	return h, nil
}

func (p *priorityJSON) priority() *H2Priority {
	if p == nil {
		return nil
	}
	return &H2Priority{StreamDep: p.StreamDep, Exclusive: p.Exclusive, Weight: p.Weight}
}
