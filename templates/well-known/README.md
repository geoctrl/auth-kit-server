# Well-known files for passkeys and app links

These live on the **app's root domain** (the passkey rpID, e.g. `fullplate.app`), not on the auth service.

| File                         | Serve at                                                       | Content-Type                                  |
| ---------------------------- | -------------------------------------------------------------- | --------------------------------------------- |
| `apple-app-site-association` | `https://fullplate.app/.well-known/apple-app-site-association` | `application/json`, no redirect, no extension |
| `assetlinks.json`            | `https://fullplate.app/.well-known/assetlinks.json`            | `application/json`                            |

Replace `TEAMID`, bundle id, package name and fingerprints. Get an Android fingerprint with
`keytool -list -v -keystore <keystore>` (SHA-256, colon-separated). The matching
`PASSKEY_ORIGINS` entry is `android:apk-key-hash:<base64url of the same SHA-256 bytes, no padding>`:

```sh
echo "AB:CD:..." | tr -d ':' | xxd -r -p | base64 | tr '+/' '-_' | tr -d '='
```

The iOS app needs `webcredentials:fullplate.app` (and `applinks:fullplate.app` for the native redirect handoff) in its associated domains.
