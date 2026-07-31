# Capacitor Plugin MS auth
This plugin contains an implementation of MSAL for Capacitor.

## Requirements

Version 5 of this plugin requires:

* Capacitor 8; Capacitor 8.5 or newer is required for the UIScene lifecycle used with Xcode 27
* Node.js 22 or newer
* Android API 24 or newer, with compile and target SDK 36
* iOS 15 or newer and Xcode 26 or newer

The iOS implementation supports both Swift Package Manager and CocoaPods. New Capacitor 8 applications use Swift Package Manager by default.
Applications built with Xcode 27 must adopt the UIScene lifecycle. Run `npx cap migrate` in the application project to apply Capacitor's scene migration.

## Installation
* `yarn add @recognizebv/capacitor-plugin-msauth`
* `npx cap sync`
* Create an app registration
* In the app registration, go to Authentication, and then Add platform, and then iOS/macOS
* You will be asked for a bundle identifier, which you can find in Xcode (under the General tab of your project)
* Do the same for Android. When asked for the package name, use the name defined in `AndroidManifest.xml`.
* In the Signature section, generate a hash for your key. You will need this key hash later.
* (iOS) Add a new keychain group to your project's Signing & Capabilities. The keychain group should be `com.microsoft.adalcache`
* (iOS) Configure URL-schemes by adding the following to your `Info.plist` file:
```
<key>CFBundleURLTypes</key>
<array>
    <dict>
        <key>CFBundleURLSchemes</key>
        <array>
            <string>msauth.$(PRODUCT_BUNDLE_IDENTIFIER)</string>
        </array>
    </dict>
</array>
<key>LSApplicationQueriesSchemes</key>
<array>
    <string>msauthv2</string>
    <string>msauthv3</string>
</array>
```
* (iOS) Add `import RecognizebvCapacitorPluginMsauth` to the top of the AppDelegate file to ensure that the library is linked
* (iOS) The plugin automatically handles MSAL redirect URLs forwarded by Capacitor from either `AppDelegate` or `SceneDelegate`. Keep Capacitor's generated delegate proxy calls intact and do not also call `MsAuthPlugin.checkAppOpen`, because MSAL must process each redirect URL exactly once.
* (iOS) If a custom app delegate or scene delegate does not forward URL callbacks to Capacitor, call `MsAuthPlugin.checkAppOpen` exactly once from that custom callback.

* (Android) In the `AndroidManifest.xml` file, append the following code within the `<application>` section:
```xml
<activity
        android:name="com.microsoft.identity.client.BrowserTabActivity"
        android:exported="true">
    <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="msauth"
              android:host="<package name>"
              android:path="/<key hash, with prepending slash>" />
    </intent-filter>
</activity>
```

Note that there are two placeholders, one for you package name and one for the key hash.

* (Android) Add the following snippet to the `build.gradle` file in the `android/` folder
```gradle
allprojects {
    repositories {
        maven {
            url = 'https://pkgs.dev.azure.com/MicrosoftDeviceSDK/DuoSDK-Public/_packaging/Duo-SDK-Feed/maven/v1'
        }
    }
}
```

## Usage
The plugin exposes `login`, `logout`, and `logoutAll` methods.

### Login
```typescript
import { MsAuthPlugin } from '@recognizebv/capacitor-plugin-msauth';

const result = await MsAuthPlugin.login({
    clientId: '<client id>',
    tenant: '<tenant, defaults to common>',
    domainHint: '<domainHint>',
    scopes: ['<scopes, defaults to no scopes>'],
    keyHash: '<Android only, the key hash as obtained above>',
    authorityType: '<AAD/B2C/CIAM>',
    authorityUrl: '<To sign the user into a specific CIAM tenant, configure with a specific authority. For example: https://xxx.ciamlogin.com/dddd5555-eeee-6666-ffff-00001111aaaa>',
    extraQueryParameters: { 'ui_locales': 'el' }, // optionally set UI language
    forceInteractive: true, // optionally, force interactive even when logged in (e.g when you want to open a Reset Password flow)
    preferEphemeralSession: true // iOS only, set prefersEphemeralWebBrowserSession, to prevent warning popup and not share sessions with Safari
});

const accessToken = result.accessToken;
```

### Logout
```typescript
import { MsAuthPlugin } from '@recognizebv/capacitor-plugin-msauth';

await MsAuthPlugin.logout({
    clientId: '<client id>',
    tenant: '<tenant, defaults to common>',
    domainHint: '<domainHint>',
    keyHash: '<Android only, the key hash as obtained above>',
});
```
## MSAL Versions
There are some scenarios where the default project may be generated in such a way which prevents a build from succeeding. To get around this, a variable has been exposed to allow users to configure the Microsoft Authentication library version. By setting the `recognizebvMSALVersion` variable in your root `build.gradle` you can override the default version used during dependency resolution. See this [issue](https://github.com/recognizegroup/capacitor-plugin-msauth/issues/42) for more details. Here's an example you can place in your root `build.gradle` file to override the MSAL version.

```groovy
ext {
  recognizebvMSALVersion = '5.3.0' // This version fixed the open telemetry issue described in issue #42.
}
```
