//go:build linux

package nftables

import (
	"errors"
	"fmt"
	"testing"

	"github.com/google/nftables"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func Test_Firewall_SaveAndRestore(t *testing.T) {
	t.Parallel()

	t.Run("enable", func(t *testing.T) {
		t.Parallel()

		testCases := map[string]struct {
			configure     func(mockConn *MockConn)
			dialError     error
			expectedError string
		}{
			"no_stale_table": {
				configure: func(mockConn *MockConn) {
					mockConn.EXPECT().ListTables().Return(nil, nil)
				},
			},
			"stale_table_removed": {
				configure: func(mockConn *MockConn) {
					tables := []*nftables.Table{
						{Family: nftables.TableFamilyINet, Name: gluetunTableName},
					}
					mockConn.EXPECT().ListTables().Return(tables, nil)
					mockConn.EXPECT().DelTable(tables[0])
					mockConn.EXPECT().Flush().Return(nil)
				},
			},
			"foreign_tables_left_alone": {
				configure: func(mockConn *MockConn) {
					tables := []*nftables.Table{
						{Family: nftables.TableFamilyINet, Name: "firewalld"},
						{Family: nftables.TableFamilyINet, Name: "brute"},
					}
					mockConn.EXPECT().ListTables().Return(tables, nil)
				},
			},
			"dial_error": {
				dialError:     errors.New("dial failed"),
				expectedError: "creating nftables connection: dial failed",
			},
			"list_tables_error": {
				configure: func(mockConn *MockConn) {
					mockConn.EXPECT().ListTables().Return(nil, errors.New("list tables failed"))
				},
				expectedError: "removing stale gluetun table: listing tables: list tables failed",
			},
			"flush_error": {
				configure: func(mockConn *MockConn) {
					tables := []*nftables.Table{
						{Family: nftables.TableFamilyINet, Name: gluetunTableName},
					}
					mockConn.EXPECT().ListTables().Return(tables, nil)
					mockConn.EXPECT().DelTable(tables[0])
					mockConn.EXPECT().Flush().Return(errors.New("flush failed"))
				},
				expectedError: "removing stale gluetun table: flush failed",
			},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockConn := NewMockConn(ctrl)
				mockLogger := NewMockLogger(ctrl)
				f := &Firewall{
					dial:   func() (conn, error) { return mockConn, testCase.dialError },
					logger: mockLogger,
					// Rules tracked by a previous session, which must be dropped
					// with the stale table.
					rules: []*nftables.Rule{trackedInputRule(t, testAcceptExprs())},
				}

				if testCase.configure != nil {
					testCase.configure(mockConn)
				}

				restore, err := f.SaveAndRestore(t.Context())

				if testCase.expectedError != "" {
					assert.ErrorContains(t, err, testCase.expectedError)
					assert.Nil(t, restore)
					return
				}
				require.NoError(t, err)
				require.NotNil(t, restore)
				assert.Nil(t, f.rules)
			})
		}
	})

	t.Run("restore", func(t *testing.T) {
		t.Parallel()

		t.Run("removes_the_table_of_the_session", func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockConn := NewMockConn(ctrl)
			mockLogger := NewMockLogger(ctrl)
			f := &Firewall{dial: func() (conn, error) { return mockConn, nil }, logger: mockLogger}

			// Nothing to remove when the firewall is enabled.
			mockConn.EXPECT().ListTables().Return(nil, nil)
			restore, err := f.SaveAndRestore(t.Context())
			require.NoError(t, err)

			// The session added rules, tracked for removal.
			f.rules = []*nftables.Rule{trackedInputRule(t, testAcceptExprs())}

			// Disabling the firewall removes the whole table, and with it the
			// tracked rules.
			tables := []*nftables.Table{
				{Family: nftables.TableFamilyINet, Name: gluetunTableName},
			}
			mockConn.EXPECT().ListTables().Return(tables, nil)
			mockConn.EXPECT().DelTable(tables[0])
			mockConn.EXPECT().Flush().Return(nil)
			restore(t.Context())
			assert.Nil(t, f.rules)

			// Calling restore again does nothing, since the table is gone.
			mockConn.EXPECT().ListTables().Return(nil, nil)
			restore(t.Context())
		})

		t.Run("dial_error_is_a_warning", func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockConn := NewMockConn(ctrl)
			mockLogger := NewMockLogger(ctrl)
			dialError := errors.New("dial failed")
			dialCalls := 0
			f := &Firewall{logger: mockLogger, dial: func() (conn, error) {
				dialCalls++
				if dialCalls == 1 {
					return mockConn, nil
				}
				return nil, dialError
			}}

			mockConn.EXPECT().ListTables().Return(nil, nil)
			restore, err := f.SaveAndRestore(t.Context())
			require.NoError(t, err)

			assertLoggedWarning(t, mockLogger,
				"creating nftables connection to remove the gluetun table: dial failed")
			restore(t.Context())
		})

		t.Run("remove_error_is_a_warning", func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockConn := NewMockConn(ctrl)
			mockLogger := NewMockLogger(ctrl)
			f := &Firewall{dial: func() (conn, error) { return mockConn, nil }, logger: mockLogger}

			mockConn.EXPECT().ListTables().Return(nil, nil)
			restore, err := f.SaveAndRestore(t.Context())
			require.NoError(t, err)

			tables := []*nftables.Table{
				{Family: nftables.TableFamilyINet, Name: gluetunTableName},
			}
			mockConn.EXPECT().ListTables().Return(tables, nil)
			mockConn.EXPECT().DelTable(tables[0])
			mockConn.EXPECT().Flush().Return(errors.New("flush failed"))
			assertLoggedWarning(t, mockLogger, "removing the gluetun table: flush failed")
			restore(t.Context())
		})
	})
}

// assertLoggedWarning expects a single call to [Logger.Warnf] and asserts on
// the rendered message. The error argument is matched loosely, since the
// production code passes the error object itself rather than a string.
func assertLoggedWarning(t *testing.T, mockLogger *MockLogger, expected string) {
	t.Helper()
	mockLogger.EXPECT().Warnf(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(format string, args ...any) {
			assert.Equal(t, expected, fmt.Sprintf(format, args...))
		},
	)
}
