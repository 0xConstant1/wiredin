package wire

import "testing"

func TestErrCodeString(t *testing.T) {
	tests := []struct {
		give ErrCode
		want string
	}{
		{give: ErrCodeNo, want: "NO_ERROR"},
		{give: ErrCodeRefusedStream, want: "REFUSED_STREAM"},
		{give: ErrCodeHTTP11Required, want: "HTTP_1_1_REQUIRED"},
		{give: 0xe, want: "unknown error code 0xe"},
		{give: 0xffffffff, want: "unknown error code 0xffffffff"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.give.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestErrorStrings(t *testing.T) {
	tests := []struct {
		name string
		give error
		want string
	}{
		{
			name: "stream remote",
			give: &StreamError{StreamID: 3, Code: ErrCodeRefusedStream, Remote: true},
			want: "httpc: stream 3 reset by server: REFUSED_STREAM",
		},
		{
			name: "stream local",
			give: &StreamError{StreamID: 5, Code: ErrCodeCancel},
			want: "httpc: stream 5 reset by client: CANCEL",
		},
		{
			name: "goaway",
			give: &GoAwayError{LastStreamID: 7, Code: ErrCodeNo, Debug: "bye"},
			want: `httpc: server sent GOAWAY with last stream 7: NO_ERROR "bye"`,
		},
		{
			name: "conn",
			give: &ConnError{Code: ErrCodeProtocol, Reason: "DATA on stream 0"},
			want: "httpc: connection error PROTOCOL_ERROR: DATA on stream 0",
		},
		{
			name: "proxy",
			give: &ProxyError{StatusCode: 407, Status: "Proxy Authentication Required"},
			want: "httpc: proxy refused the tunnel: 407 Proxy Authentication Required",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.give.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}
