package wiredin

type (
	webSocketJSON struct {
		Headers              []fieldJSON      `json:"headers,omitempty"`
		Redirects            int              `json:"redirects,omitempty"`
		RedirectHeaders      []fieldJSON      `json:"redirect_headers,omitempty"`
		PlainRedirectHeaders []fieldJSON      `json:"plain_redirect_headers,omitempty"`
		H2                   *webSocketH2JSON `json:"h2,omitempty"`
		NoALPN               bool             `json:"no_alpn,omitempty"`
		NoCertCompression    bool             `json:"no_cert_compression,omitempty"`
		Queue                string           `json:"queue,omitempty"`
		QueueDelayMS         int64            `json:"queue_delay_ms,omitempty"`
		FragmentRing         int              `json:"fragment_ring,omitempty"`
		FragmentAbove        int              `json:"fragment_above,omitempty"`
		HeaderApart          int              `json:"header_apart,omitempty"`
		WriteMax             int              `json:"write_max,omitempty"`
		DeflateMin           int              `json:"deflate_min,omitempty"`
		DeflateSmaller       bool             `json:"deflate_smaller,omitempty"`
		DeflateShrinks       bool             `json:"deflate_shrinks,omitempty"`
		AnswerInPieces       bool             `json:"answer_in_pieces,omitempty"`
		PongEveryMS          int64            `json:"pong_every_ms,omitempty"`
		AppCloses            bool             `json:"app_closes,omitempty"`
		CloseTimeoutMS       int64            `json:"close_timeout_ms,omitempty"`
		HangupTimeoutMS      int64            `json:"hangup_timeout_ms,omitempty"`
		OnFault              string           `json:"on_fault,omitempty"`
		SilentFaults         []string         `json:"silent_faults,omitempty"`
		UTF8AtOnce           bool             `json:"utf8_at_once,omitempty"`
		BadCloseCodes        []int            `json:"bad_close_codes,omitempty"`
		CloseCodes           []int            `json:"close_codes,omitempty"`
		BadCodeUnanswered    bool             `json:"bad_code_unanswered,omitempty"`
		Ignores              []string         `json:"ignores,omitempty"`
	}

	webSocketH2JSON struct {
		Headers       []fieldJSON   `json:"headers,omitempty"`
		Priority      *priorityJSON `json:"priority,omitempty"`
		DataMax       int           `json:"data_max,omitempty"`
		EndStream     bool          `json:"end_stream,omitempty"`
		Resets        bool          `json:"resets,omitempty"`
		Remembers     bool          `json:"remembers,omitempty"`
		FaultEndsConn bool          `json:"fault_ends_conn,omitempty"`
	}
)

var (
	_queueNames = enumNames[WebSocketQueue]{
		what: "WebSocket queue", first: QueueNone,
		names: []string{"none", "port", "host"},
	}
	_faultReportNames = enumNames[FaultReport]{
		what: "fault report", first: FaultSilent,
		names: []string{"silent", "code", "reason", "protocol"},
	}
	_faultNames = enumNames[WebSocketFault]{
		what: "WebSocket fault", first: FaultMasked,
		names: []string{
			"masked", "reserved", "opcode", "control", "length", "continuation", "unfinished",
			"utf8", "close_code", "deflate",
		},
	}
)

func webSocketDurations(w *WebSocketStack, j *webSocketJSON) []durationField {
	return []durationField{
		{"websocket queue delay", &w.QueueDelay, &j.QueueDelayMS},
		{"websocket pong interval", &w.PongEvery, &j.PongEveryMS},
		{"websocket close timeout", &w.CloseTimeout, &j.CloseTimeoutMS},
		{"websocket hangup timeout", &w.HangupTimeout, &j.HangupTimeoutMS},
	}
}

func webSocketToJSON(w *WebSocketStack) (*webSocketJSON, error) {
	if w == nil {
		return nil, nil
	}
	out := &webSocketJSON{
		Headers:              templateToJSON(w.Headers),
		Redirects:            w.Redirects,
		RedirectHeaders:      templateToJSON(w.RedirectHeaders),
		PlainRedirectHeaders: templateToJSON(w.PlainRedirectHeaders),
		NoALPN:               w.NoALPN,
		NoCertCompression:    w.NoCertCompression,
		FragmentRing:         w.FragmentRing,
		FragmentAbove:        w.FragmentAbove,
		HeaderApart:          w.HeaderApart,
		WriteMax:             w.WriteMax,
		DeflateMin:           w.DeflateMin,
		DeflateSmaller:       w.DeflateSmaller,
		DeflateShrinks:       w.DeflateShrinks,
		AnswerInPieces:       w.AnswerInPieces,
		CloseCodes:           w.CloseCodes,
		BadCodeUnanswered:    w.BadCodeUnanswered,
		AppCloses:            w.AppCloses,
		OnFault:              _faultReportNames.name(w.OnFault),
		UTF8AtOnce:           w.UTF8AtOnce,
		BadCloseCodes:        w.BadCloseCodes,
		Queue:                _queueNames.name(w.Queue),
	}
	for _, f := range w.SilentFaults {
		out.SilentFaults = append(out.SilentFaults, _faultNames.name(f))
	}
	for _, f := range w.Ignores {
		out.Ignores = append(out.Ignores, _faultNames.name(f))
	}
	if h := w.H2; h != nil {
		out.H2 = &webSocketH2JSON{
			Headers:       templateToJSON(h.Headers),
			Priority:      priorityToJSON(h.Priority),
			DataMax:       h.DataMax,
			EndStream:     h.EndStream,
			Resets:        h.Resets,
			Remembers:     h.Remembers,
			FaultEndsConn: h.FaultEndsConn,
		}
	}
	return out, durationsToJSON(webSocketDurations(w, out))
}

func (in *webSocketJSON) stack() (*WebSocketStack, error) {
	if in == nil {
		return nil, nil
	}
	w := &WebSocketStack{
		Redirects:         in.Redirects,
		NoALPN:            in.NoALPN,
		NoCertCompression: in.NoCertCompression,
		FragmentRing:      in.FragmentRing,
		FragmentAbove:     in.FragmentAbove,
		HeaderApart:       in.HeaderApart,
		WriteMax:          in.WriteMax,
		DeflateMin:        in.DeflateMin,
		DeflateSmaller:    in.DeflateSmaller,
		DeflateShrinks:    in.DeflateShrinks,
		AnswerInPieces:    in.AnswerInPieces,
		CloseCodes:        in.CloseCodes,
		BadCodeUnanswered: in.BadCodeUnanswered,
		AppCloses:         in.AppCloses,
		UTF8AtOnce:        in.UTF8AtOnce,
		BadCloseCodes:     in.BadCloseCodes,
	}
	var err error
	if w.Headers, err = templateFromJSON(in.Headers); err != nil {
		return nil, err
	}
	if w.RedirectHeaders, err = templateFromJSON(in.RedirectHeaders); err != nil {
		return nil, err
	}
	if w.PlainRedirectHeaders, err = templateFromJSON(in.PlainRedirectHeaders); err != nil {
		return nil, err
	}
	if w.Queue, err = _queueNames.value(in.Queue); err != nil {
		return nil, err
	}
	if w.OnFault, err = _faultReportNames.value(in.OnFault); err != nil {
		return nil, err
	}
	for _, name := range in.SilentFaults {
		f, err := _faultNames.value(name)
		if err != nil {
			return nil, err
		}
		w.SilentFaults = append(w.SilentFaults, f)
	}
	for _, name := range in.Ignores {
		f, err := _faultNames.value(name)
		if err != nil {
			return nil, err
		}
		w.Ignores = append(w.Ignores, f)
	}
	if h := in.H2; h != nil {
		w.H2 = &WebSocketH2{
			Priority:      h.Priority.priority(),
			DataMax:       h.DataMax,
			EndStream:     h.EndStream,
			Resets:        h.Resets,
			Remembers:     h.Remembers,
			FaultEndsConn: h.FaultEndsConn,
		}
		if w.H2.Headers, err = templateFromJSON(h.Headers); err != nil {
			return nil, err
		}
	}
	return w, durationsFromJSON(webSocketDurations(w, in))
}
