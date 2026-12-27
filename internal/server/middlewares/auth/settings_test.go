package auth

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_Role_Validate(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		role       Role
		errMessage string
	}{
		"route_without_method": {
			role: Role{
				Name:   "role1",
				Auth:   AuthNone,
				Routes: []string{"GET /v1/vpn/status", "/v1/portforward"},
			},
			errMessage: `route 2 of 2: route is not in the format "<http method> <path>": "/v1/portforward"`,
		},
		"route_empty": {
			role: Role{
				Name:   "role1",
				Auth:   AuthNone,
				Routes: []string{""},
			},
			errMessage: `route 1 of 1: route is not in the format "<http method> <path>": ""`,
		},
		"route_path_not_supported": {
			role: Role{
				Name:   "role1",
				Auth:   AuthNone,
				Routes: []string{"GET /v1/unknown"},
			},
			errMessage: "route 1 of 1: route path not supported by the control server: /v1/unknown",
		},
		"route_method_not_supported": {
			role: Role{
				Name:   "role1",
				Auth:   AuthNone,
				Routes: []string{"PUT /v1/version"},
			},
			errMessage: "route 1 of 1: route method not supported for the path: PUT for path /v1/version",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := testCase.role.Validate()

			assert.ErrorContains(t, err, testCase.errMessage)
		})
	}
}
