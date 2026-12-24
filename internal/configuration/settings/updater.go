package settings

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/qdm12/gluetun/internal/constants/providers"
	"github.com/qdm12/gosettings"
	"github.com/qdm12/gosettings/reader"
	"github.com/qdm12/gosettings/validate"
	"github.com/qdm12/gotree"
)

// Updater contains settings to configure the VPN
// server information updater.
type Updater struct {
	// Period is the period for which the updater
	// should run. It can be set to 0 to disable the
	// updater. It cannot be nil in the internal state.
	// TODO change to value and add Enabled field.
	Period *time.Duration
	// MinRatio is the minimum ratio of servers to
	// find per provider, compared to the total current
	// number of servers. It defaults to 0.8.
	MinRatio float64
	// Providers is the list of VPN service providers
	// to update server information for.
	Providers []string
	// PreferDirectDownload is whether to prefer direct download of
	// server data from Github (recommended).
	PreferDirectDownload *bool
	// ProtonEmail is the email to authenticate with the Proton API.
	ProtonEmail *string
	// ProtonPassword is the password to authenticate with the Proton API.
	ProtonPassword *string
	// ProtonTOTPSecret is the TOTP secret key to use for two-factor authentication
	// with the Proton API. It can be a base32 string or an otpauth:// URL.
	ProtonTOTPSecret *string
	// ProtonTOTPCode is the temporary 6-digit TOTP code to use for
	// two-factor authentication with the Proton API, as shown in the
	// authenticator app. It can only be set with the `gluetun update`
	// -proton-totp-code flag, not with environment variables, since it is
	// only valid for a short time. The TOTP secret takes precedence when
	// both are set.
	ProtonTOTPCode *string
}

func (u Updater) Validate() (err error) {
	const minPeriod = time.Minute
	if *u.Period > 0 && *u.Period < minPeriod {
		return fmt.Errorf("VPN server data updater period is too small: "+
			"%d must be larger than %s", *u.Period, minPeriod)
	}

	if u.MinRatio <= 0 || u.MinRatio > 1 {
		return fmt.Errorf("minimum ratio is not valid: "+
			"%.2f must be between 0+ and 1", u.MinRatio)
	}

	validProviders := providers.All()
	for _, provider := range u.Providers {
		err = validate.IsOneOf(provider, validProviders...)
		if err != nil {
			return fmt.Errorf("VPN provider name is not valid: %w", err)
		}

		if provider == providers.Protonvpn {
			authenticatedAPI := *u.ProtonEmail != "" || *u.ProtonPassword != ""
			if authenticatedAPI {
				switch {
				case *u.ProtonEmail == "":
					return errors.New("proton email is missing")
				case *u.ProtonPassword == "":
					return errors.New("proton password is missing")
				}
			}
		}
	}

	return nil
}

func (u *Updater) copy() (copied Updater) {
	return Updater{
		Period:               gosettings.CopyPointer(u.Period),
		MinRatio:             u.MinRatio,
		Providers:            gosettings.CopySlice(u.Providers),
		PreferDirectDownload: gosettings.CopyPointer(u.PreferDirectDownload),
		ProtonEmail:          gosettings.CopyPointer(u.ProtonEmail),
		ProtonPassword:       gosettings.CopyPointer(u.ProtonPassword),
		ProtonTOTPSecret:     gosettings.CopyPointer(u.ProtonTOTPSecret),
		ProtonTOTPCode:       gosettings.CopyPointer(u.ProtonTOTPCode),
	}
}

// overrideWith overrides fields of the receiver
// settings object with any field set in the other
// settings.
func (u *Updater) overrideWith(other Updater) {
	u.Period = gosettings.OverrideWithPointer(u.Period, other.Period)
	u.MinRatio = gosettings.OverrideWithComparable(u.MinRatio, other.MinRatio)
	u.Providers = gosettings.OverrideWithSlice(u.Providers, other.Providers)
	u.PreferDirectDownload = gosettings.OverrideWithPointer(u.PreferDirectDownload, other.PreferDirectDownload)
	u.ProtonEmail = gosettings.OverrideWithPointer(u.ProtonEmail, other.ProtonEmail)
	u.ProtonPassword = gosettings.OverrideWithPointer(u.ProtonPassword, other.ProtonPassword)
	u.ProtonTOTPSecret = gosettings.OverrideWithPointer(u.ProtonTOTPSecret, other.ProtonTOTPSecret)
	u.ProtonTOTPCode = gosettings.OverrideWithPointer(u.ProtonTOTPCode, other.ProtonTOTPCode)
}

func (u *Updater) SetDefaults(vpnProvider string) {
	u.Period = gosettings.DefaultPointer(u.Period, 0)

	if u.MinRatio == 0 {
		const defaultMinRatio = 0.8
		u.MinRatio = defaultMinRatio
	}

	if len(u.Providers) == 0 && vpnProvider != providers.Custom {
		u.Providers = []string{vpnProvider}
	}

	// Set these to empty strings to avoid nil pointer panics
	u.PreferDirectDownload = gosettings.DefaultPointer(u.PreferDirectDownload, false)
	u.ProtonEmail = gosettings.DefaultPointer(u.ProtonEmail, "")
	u.ProtonPassword = gosettings.DefaultPointer(u.ProtonPassword, "")
	u.ProtonTOTPSecret = gosettings.DefaultPointer(u.ProtonTOTPSecret, "")
	u.ProtonTOTPCode = gosettings.DefaultPointer(u.ProtonTOTPCode, "")
}

func (u Updater) String() string {
	return u.toLinesNode().String()
}

func (u Updater) toLinesNode() (node *gotree.Node) {
	if *u.Period == 0 || len(u.Providers) == 0 {
		return nil
	}

	node = gotree.New("Server data updater settings:")
	node.Appendf("Update period: %s", *u.Period)
	node.Appendf("Minimum ratio: %.1f", u.MinRatio)
	node.Appendf("Providers to update: %s", strings.Join(u.Providers, ", "))
	node.Appendf("Prefer direct download: %s", gosettings.BoolToYesNo(u.PreferDirectDownload))
	if slices.Contains(u.Providers, providers.Protonvpn) {
		node.Appendf("Proton API email: %s", *u.ProtonEmail)
		node.Appendf("Proton API password: %s", gosettings.ObfuscateKey(*u.ProtonPassword))
		if *u.ProtonTOTPSecret != "" {
			node.Appendf("Proton API TOTP secret: %s", gosettings.ObfuscateKey(*u.ProtonTOTPSecret))
		}
		if *u.ProtonTOTPCode != "" {
			node.Appendf("Proton API TOTP code: %s", gosettings.ObfuscateKey(*u.ProtonTOTPCode))
		}
	}

	return node
}

func (u *Updater) read(r *reader.Reader) (err error) {
	u.Period, err = r.DurationPtr("UPDATER_PERIOD")
	if err != nil {
		return err
	}

	u.MinRatio, err = r.Float64("UPDATER_MIN_RATIO")
	if err != nil {
		return err
	}

	u.Providers = r.CSV("UPDATER_VPN_SERVICE_PROVIDERS")

	u.PreferDirectDownload, err = r.BoolPtr("UPDATER_PREFER_DIRECT_DOWNLOAD")
	if err != nil {
		return err
	}

	u.ProtonEmail = r.Get("UPDATER_PROTONVPN_EMAIL")
	if u.ProtonEmail == nil {
		protonUsername := r.String("UPDATER_PROTONVPN_USERNAME", reader.IsRetro("UPDATER_PROTONVPN_EMAIL"))
		if protonUsername != "" {
			protonEmail := protonUsername + "@protonmail.com"
			u.ProtonEmail = &protonEmail
		}
	}
	u.ProtonPassword = r.Get("UPDATER_PROTONVPN_PASSWORD", reader.ForceLowercase(false))
	u.ProtonTOTPSecret = r.Get("UPDATER_PROTONVPN_TOTP_SECRET")

	return nil
}
