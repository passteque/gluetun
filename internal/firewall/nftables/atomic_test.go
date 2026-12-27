//go:build linux

package nftables

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// errorContains is a [gomock.Matcher] matching an error argument whose message
// contains the given substring, for the arguments which are not stable strings,
// like the errors the production code passes to [Logger.Warnf].
type errorContains string

func (e errorContains) String() string {
	return fmt.Sprintf("error containing %q", string(e))
}

func (e errorContains) Matches(x any) bool {
	err, ok := x.(error)
	return ok && strings.Contains(err.Error(), string(e))
}

func Test_Firewall_SaveAndRestore(t *testing.T) {
	t.Parallel()

	t.Run("enable", func(t *testing.T) {
		t.Parallel()

		testCases := map[string]struct {
			configure     func(t *testing.T) *MockConn
			dialError     error
			expectedError string
		}{
			"no_stale_table": {
				configure: func(t *testing.T) *MockConn {
					t.Helper()
					ctrl := gomock.NewController(t)
					mockConn := NewMockConn(ctrl)
					mockConn.EXPECT().ListTables().Return(nil, nil)
					return mockConn
				},
			},
			"stale_table_removed": {
				configure: func(t *testing.T) *MockConn {
					t.Helper()
					ctrl := gomock.NewController(t)
					mockConn := NewMockConn(ctrl)
					tables := []*nftables.Table{
						{Family: nftables.TableFamilyINet, Name: gluetunTableName},
					}
					mockConn.EXPECT().ListTables().Return(tables, nil)
					mockConn.EXPECT().DelTable(tables[0])
					mockConn.EXPECT().Flush().Return(nil)
					return mockConn
				},
			},
			"foreign_tables_left_alone": {
				configure: func(t *testing.T) *MockConn {
					t.Helper()
					ctrl := gomock.NewController(t)
					mockConn := NewMockConn(ctrl)
					tables := []*nftables.Table{
						{Family: nftables.TableFamilyINet, Name: "firewalld"},
						{Family: nftables.TableFamilyINet, Name: "brute"},
					}
					mockConn.EXPECT().ListTables().Return(tables, nil)
					return mockConn
				},
			},
			"dial_error": {
				configure: func(t *testing.T) *MockConn {
					t.Helper()
					ctrl := gomock.NewController(t)
					return NewMockConn(ctrl)
				},
				dialError:     errors.New("dial failed"),
				expectedError: "creating nftables connection: dial failed",
			},
			"list_tables_error": {
				configure: func(t *testing.T) *MockConn {
					t.Helper()
					ctrl := gomock.NewController(t)
					mockConn := NewMockConn(ctrl)
					mockConn.EXPECT().ListTables().Return(nil, errors.New("list tables failed"))
					return mockConn
				},
				expectedError: "removing stale gluetun table: getting gluetun table: listing tables: list tables failed",
			},
			"flush_error": {
				configure: func(t *testing.T) *MockConn {
					t.Helper()
					ctrl := gomock.NewController(t)
					mockConn := NewMockConn(ctrl)
					tables := []*nftables.Table{
						{Family: nftables.TableFamilyINet, Name: gluetunTableName},
					}
					mockConn.EXPECT().ListTables().Return(tables, nil)
					mockConn.EXPECT().DelTable(tables[0])
					mockConn.EXPECT().Flush().Return(errors.New("flush failed"))
					return mockConn
				},
				expectedError: "removing stale gluetun table: flushing: flush failed",
			},
		}

		for name, testCase := range testCases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockLogger := NewMockLogger(ctrl)
				mockConn := testCase.configure(t)
				firewall := &Firewall{
					dial:   func() (conn, error) { return mockConn, testCase.dialError },
					logger: mockLogger,
					// Rules tracked by a previous session, which must be dropped
					// with the stale table.
					rules: []*nftables.Rule{{
						Table: &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName},
						Chain: &nftables.Chain{Name: inputChainName},
						Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}},
					}},
				}

				restore, err := firewall.SaveAndRestore(t.Context())

				if testCase.expectedError != "" {
					assert.ErrorContains(t, err, testCase.expectedError)
					assert.Nil(t, restore)
					return
				}
				require.NoError(t, err)
				require.NotNil(t, restore)
				assert.Nil(t, firewall.rules)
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
			firewall := &Firewall{
				dial:   func() (conn, error) { return mockConn, nil },
				logger: mockLogger,
			}

			// Nothing to remove when the firewall is enabled.
			mockConn.EXPECT().ListTables().Return(nil, nil)
			restore, err := firewall.SaveAndRestore(t.Context())
			require.NoError(t, err)

			// The session added rules, tracked for removal.
			firewall.rules = []*nftables.Rule{{
				Table: &nftables.Table{Family: nftables.TableFamilyINet, Name: gluetunTableName},
				Chain: &nftables.Chain{Name: inputChainName},
				Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictAccept}},
			}}

			// Disabling the firewall removes the whole table, and with it the
			// tracked rules.
			tables := []*nftables.Table{
				{Family: nftables.TableFamilyINet, Name: gluetunTableName},
			}
			mockConn.EXPECT().ListTables().Return(tables, nil)
			mockConn.EXPECT().DelTable(tables[0])
			mockConn.EXPECT().Flush().Return(nil)
			restore(t.Context())
			assert.Nil(t, firewall.rules)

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
			firewall := &Firewall{logger: mockLogger, dial: func() (conn, error) {
				dialCalls++
				if dialCalls == 1 {
					return mockConn, nil
				}
				return nil, dialError
			}}

			mockConn.EXPECT().ListTables().Return(nil, nil)
			restore, err := firewall.SaveAndRestore(t.Context())
			require.NoError(t, err)

			mockLogger.EXPECT().Warnf("creating nftables connection to remove the %s table: %s",
				gluetunTableName, errorContains("dial failed"))
			restore(t.Context())
		})

		t.Run("remove_error_is_a_warning", func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockConn := NewMockConn(ctrl)
			mockLogger := NewMockLogger(ctrl)
			firewall := &Firewall{
				dial:   func() (conn, error) { return mockConn, nil },
				logger: mockLogger,
			}

			mockConn.EXPECT().ListTables().Return(nil, nil)
			restore, err := firewall.SaveAndRestore(t.Context())
			require.NoError(t, err)

			tables := []*nftables.Table{
				{Family: nftables.TableFamilyINet, Name: gluetunTableName},
			}
			mockConn.EXPECT().ListTables().Return(tables, nil)
			mockConn.EXPECT().DelTable(tables[0])
			mockConn.EXPECT().Flush().Return(errors.New("flush failed"))
			mockLogger.EXPECT().Warnf("removing the %s table: %s",
				gluetunTableName, errorContains("flushing: flush failed"))
			restore(t.Context())
		})
	})
}
