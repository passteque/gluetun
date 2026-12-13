package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gluetun/internal/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_VPNHandler_PatchSettings(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		body                string
		makeHandler         func(ctrl *gomock.Controller) *vpnHandler
		statusCode          int
		responseContains    string
		responseNotContains string
	}{
		"rejects_unknown_field_when_payload_uses_legacy_names": {
			body: `{"Provider":{"ServerSelection":{"Countries":["Netherlands"]}}}`,
			makeHandler: func(ctrl *gomock.Controller) *vpnHandler {
				return &vpnHandler{looper: NewMockVPNLooper(ctrl)}
			},
			statusCode:          http.StatusBadRequest,
			responseContains:    `json: unknown field "ServerSelection"`,
			responseNotContains: "settings left unchanged",
		},
		"keeps_port_forwarding_ports_count": {
			body: `{}`,
			makeHandler: func(ctrl *gomock.Controller) *vpnHandler {
				var allSettings settings.Settings
				allSettings.VPN.Provider.Name = providers.Protonvpn
				allSettings.VPN.OpenVPN.User = new("user")
				allSettings.VPN.OpenVPN.Password = new("password")
				allSettings.VPN.Provider.PortForwarding.Enabled = new(true)
				allSettings.VPN.Provider.PortForwarding.ListeningPorts = []uint16{8080}
				allSettings.SetDefaults()
				currentSettings := allSettings.VPN

				looper := NewMockVPNLooper(ctrl)
				// The VPN loop returns a copy of its settings, see internal/vpn/state.
				looper.EXPECT().GetSettings().DoAndReturn(currentSettings.Copy)
				looper.EXPECT().SetSettings(context.Background(), currentSettings).Return("settings updated")
				storage := NewMockStorage(ctrl)
				storage.EXPECT().GetFilterChoices(providers.Protonvpn).Return(models.FilterChoices{})
				return &vpnHandler{
					ctx:     context.Background(),
					looper:  looper,
					storage: storage,
				}
			},
			statusCode:       http.StatusOK,
			responseContains: "settings updated",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			handler := testCase.makeHandler(ctrl)
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPut,
				"/v1/vpn/settings", strings.NewReader(testCase.body))
			response := httptest.NewRecorder()

			handler.patchSettings(response, request)

			require.Equal(t, testCase.statusCode, response.Code, response.Body.String())
			assert.Contains(t, response.Body.String(), testCase.responseContains)
			if testCase.responseNotContains != "" {
				assert.NotContains(t, response.Body.String(), testCase.responseNotContains)
			}
		})
	}
}
