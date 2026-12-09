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

func Test_VPNHandler_PatchSettings_rejects_unknown_field_when_payload_uses_legacy_names(t *testing.T) {
	t.Parallel()

	const body = `{"Provider":{"ServerSelection":{"Countries":["Netherlands"]}}}`
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/v1/vpn/settings", strings.NewReader(body))
	response := httptest.NewRecorder()
	ctrl := gomock.NewController(t)
	looper := NewMockVPNLooper(ctrl)
	handler := &vpnHandler{looper: looper}

	handler.patchSettings(response, request)

	require.Equal(t, http.StatusBadRequest, response.Code)
	assert.Contains(t, response.Body.String(), `json: unknown field "ServerSelection"`)
	assert.NotContains(t, response.Body.String(), "settings left unchanged")
}

type testFilterChoicesGetter struct{}

func (testFilterChoicesGetter) GetFilterChoices(string) models.FilterChoices {
	return models.FilterChoices{}
}

type testWarner struct{}

func (testWarner) Warn(string) {}

func Test_VPNHandler_PatchSettings_keeps_port_forwarding_ports_count(t *testing.T) {
	t.Parallel()

	var allSettings settings.Settings
	allSettings.VPN.Provider.Name = providers.Protonvpn
	allSettings.VPN.OpenVPN.User = new("user")
	allSettings.VPN.OpenVPN.Password = new("password")
	allSettings.VPN.Provider.PortForwarding.Enabled = new(true)
	allSettings.VPN.Provider.PortForwarding.ListeningPorts = []uint16{8080}
	allSettings.SetDefaults()
	currentSettings := allSettings.VPN

	ctrl := gomock.NewController(t)
	looper := NewMockVPNLooper(ctrl)
	// The VPN loop returns a copy of its settings, see internal/vpn/state.
	looper.EXPECT().GetSettings().DoAndReturn(currentSettings.Copy)
	looper.EXPECT().SetSettings(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, updated settings.VPN) string {
			assert.Equal(t, uint16(1), updated.Provider.PortForwarding.PortsCount)
			return "settings updated"
		})
	handler := &vpnHandler{
		looper:  looper,
		storage: testFilterChoicesGetter{},
		warner:  testWarner{},
	}

	request := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/v1/vpn/settings", strings.NewReader(`{}`))
	response := httptest.NewRecorder()

	handler.patchSettings(response, request)

	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	assert.Equal(t, "settings updated", response.Body.String())
}
