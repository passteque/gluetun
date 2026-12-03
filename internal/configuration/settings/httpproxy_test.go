package settings

import (
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_HTTPProxy_setDefaults(t *testing.T) {
	t.Parallel()

	const customTimeout = 5 * time.Second

	testCases := map[string]struct {
		settings HTTPProxy
		expected HTTPProxy
	}{
		"empty_settings": {
			settings: HTTPProxy{},
			expected: HTTPProxy{
				User:              new(""),
				Password:          new(""),
				ListeningAddress:  ":8888",
				Enabled:           new(false),
				Stealth:           new(false),
				Log:               new(false),
				ReadHeaderTimeout: time.Second,
				ReadTimeout:       new(time.Duration(0)),
			},
		},
		"filled_settings": {
			settings: HTTPProxy{
				User:              new("alice"),
				Password:          new("secret"),
				ListeningAddress:  ":9999",
				Enabled:           new(true),
				Stealth:           new(true),
				Log:               new(true),
				ReadHeaderTimeout: customTimeout,
				ReadTimeout:       new(customTimeout),
			},
			expected: HTTPProxy{
				User:              new("alice"),
				Password:          new("secret"),
				ListeningAddress:  ":9999",
				Enabled:           new(true),
				Stealth:           new(true),
				Log:               new(true),
				ReadHeaderTimeout: customTimeout,
				ReadTimeout:       new(customTimeout),
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			testCase.settings.setDefaults()

			assert.Equal(t, testCase.expected, testCase.settings)
		})
	}
}

func Test_HTTPProxy_copy(t *testing.T) {
	t.Parallel()

	const customTimeout = 2 * time.Second

	newOriginal := func() HTTPProxy {
		return HTTPProxy{
			User:              new("alice"),
			Password:          new("secret"),
			ListeningAddress:  ":8888",
			Enabled:           new(true),
			Stealth:           new(true),
			Log:               new(true),
			ReadHeaderTimeout: customTimeout,
			ReadTimeout:       new(customTimeout),
		}
	}

	original := newOriginal()

	originalValue := reflect.ValueOf(original)
	for i := range originalValue.NumField() {
		require.Falsef(t, originalValue.Field(i).IsZero(),
			"field %s is not set in the test, update this test",
			originalValue.Type().Field(i).Name)
	}

	copied := original.copy()

	assert.Equal(t, original, copied)

	*copied.User = "changed"
	*copied.Password = "changed"
	*copied.Enabled = false
	*copied.Stealth = false
	*copied.Log = false
	*copied.ReadTimeout = time.Minute

	copiedValue := reflect.ValueOf(copied)
	for i := range originalValue.NumField() {
		if originalValue.Field(i).Kind() != reflect.Pointer {
			continue
		}
		assert.NotSame(t, originalValue.Field(i).Interface(), copiedValue.Field(i).Interface(),
			"field %s is not deep copied", originalValue.Type().Field(i).Name)
	}

	assert.Equal(t, newOriginal(), original)
}

func Test_HTTPProxy_overrideWith(t *testing.T) {
	t.Parallel()

	const customTimeout = 5 * time.Second

	testCases := map[string]struct {
		settings HTTPProxy
		other    HTTPProxy
		expected HTTPProxy
	}{
		"override_empty_with_empty": {},
		"override_empty_with_filled": {
			other: HTTPProxy{
				User:              new("alice"),
				Password:          new("secret"),
				ListeningAddress:  ":9999",
				Enabled:           new(true),
				Stealth:           new(true),
				Log:               new(true),
				ReadHeaderTimeout: customTimeout,
				ReadTimeout:       new(customTimeout),
			},
			expected: HTTPProxy{
				User:              new("alice"),
				Password:          new("secret"),
				ListeningAddress:  ":9999",
				Enabled:           new(true),
				Stealth:           new(true),
				Log:               new(true),
				ReadHeaderTimeout: customTimeout,
				ReadTimeout:       new(customTimeout),
			},
		},
		"override_filled_with_empty": {
			settings: HTTPProxy{
				User:              new("alice"),
				Password:          new("secret"),
				ListeningAddress:  ":8888",
				Enabled:           new(true),
				Stealth:           new(false),
				Log:               new(false),
				ReadHeaderTimeout: time.Second,
				ReadTimeout:       new(time.Second),
			},
			expected: HTTPProxy{
				User:              new("alice"),
				Password:          new("secret"),
				ListeningAddress:  ":8888",
				Enabled:           new(true),
				Stealth:           new(false),
				Log:               new(false),
				ReadHeaderTimeout: time.Second,
				ReadTimeout:       new(time.Second),
			},
		},
		"override_filled_with_filled": {
			settings: HTTPProxy{
				User:              new("alice"),
				Password:          new("secret"),
				ListeningAddress:  ":8888",
				Enabled:           new(false),
				Stealth:           new(false),
				Log:               new(false),
				ReadHeaderTimeout: time.Second,
				ReadTimeout:       new(time.Second),
			},
			other: HTTPProxy{
				User:              new("bob"),
				Password:          new("other"),
				ListeningAddress:  ":9999",
				Enabled:           new(true),
				Stealth:           new(true),
				Log:               new(true),
				ReadHeaderTimeout: customTimeout,
				ReadTimeout:       new(customTimeout),
			},
			expected: HTTPProxy{
				User:              new("bob"),
				Password:          new("other"),
				ListeningAddress:  ":9999",
				Enabled:           new(true),
				Stealth:           new(true),
				Log:               new(true),
				ReadHeaderTimeout: customTimeout,
				ReadTimeout:       new(customTimeout),
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			testCase.settings.overrideWith(testCase.other)

			assert.Equal(t, testCase.expected, testCase.settings)
		})
	}
}

func Test_HTTPProxy_String(t *testing.T) {
	t.Parallel()

	const customReadTimeout = 5 * time.Second

	testCases := map[string]struct {
		settings HTTPProxy
		expected string
	}{
		"disabled": {
			settings: HTTPProxy{
				Enabled: new(false),
			},
			expected: `HTTP proxy settings:
└── Enabled: no`,
		},
		"enabled": {
			settings: HTTPProxy{
				User:              new("alice"),
				Password:          new("secret"),
				ListeningAddress:  ":8888",
				Enabled:           new(true),
				Stealth:           new(false),
				Log:               new(true),
				ReadHeaderTimeout: time.Second,
				ReadTimeout:       new(time.Duration(0)),
			},
			expected: `HTTP proxy settings:
├── Enabled: yes
├── Listening address: :8888
├── User: alice
├── Password: [set]
├── Stealth mode: no
├── Log: yes
├── Read header timeout: 1s
└── Read timeout: disabled`,
		},
		"enabled_with_read_timeout": {
			settings: HTTPProxy{
				User:              new("alice"),
				Password:          new("secret"),
				ListeningAddress:  ":8888",
				Enabled:           new(true),
				Stealth:           new(false),
				Log:               new(true),
				ReadHeaderTimeout: time.Second,
				ReadTimeout:       new(customReadTimeout),
			},
			expected: `HTTP proxy settings:
├── Enabled: yes
├── Listening address: :8888
├── User: alice
├── Password: [set]
├── Stealth mode: no
├── Log: yes
├── Read header timeout: 1s
└── Read timeout: 5s`,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			result := testCase.settings.String()

			assert.Equal(t, testCase.expected, result)
		})
	}
}
