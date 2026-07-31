import Foundation
import Capacitor
import MSAL

/**
 * Please read the Capacitor iOS Plugin Development Guide
 * here: https://capacitorjs.com/docs/plugins/ios
 */
@objc(MsAuthPlugin)
public class MsAuthPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "MsAuthPlugin"
    public let jsName = "MsAuthPlugin"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "login", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "logout", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "logoutAll", returnType: CAPPluginReturnPromise)
    ]
    var appOpenHandler: (URL, [UIApplication.OpenURLOptionsKey: Any]) -> Bool = MsAuthPlugin.checkAppOpen
    private var openURLObserver: NSObjectProtocol?

    @objc override public func load() {
        if let openURLObserver {
            NotificationCenter.default.removeObserver(openURLObserver)
        }

        openURLObserver = NotificationCenter.default.addObserver(
            forName: .capacitorOpenURL,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let self,
                  let (url, options) = MsAuthPlugin.appOpenParameters(from: notification) else {
                return
            }

            _ = self.appOpenHandler(url, options)
        }
    }

    deinit {
        if let openURLObserver {
            NotificationCenter.default.removeObserver(openURLObserver)
        }
    }

    @objc func login(_ call: CAPPluginCall) {
        guard let context = createContextFromPluginCall(call) else {
            call.reject("Unable to create context, check logs")
            return
        }

        let scopes = call.getArray("scopes", String.self) ?? []
        let forceInteractive = call.getBool("forceInteractive") ?? false
        let ephemeral = call.getBool("preferEphemeralSession") ?? false
        let loginHint = call.getString("loginHint") ?? nil

        var promptType: MSALPromptType = .selectAccount
        if let prompt = call.getString("prompt")?.lowercased() {
            switch prompt {
            case "select_account":
                promptType = .selectAccount
            case "login":
                promptType = .login
            case "consent":
                promptType = .consent
            case "none":
                promptType = .promptIfNecessary
            case "create":
                promptType = .create
            default:
                print("Unrecognized prompt option: \(prompt)")
            }
        }

        var extraQueryParameters: [String: String]? = nil
        if let extraParams = call.getObject("extraQueryParameters") {
            extraQueryParameters = [:]
            for (key, value) in extraParams {
                if let stringValue = value as? String {
                    extraQueryParameters?[key] = stringValue
                }
            }
        }

        let completion: (MSALResult?) -> Void = { msalResult in
            guard let result = msalResult else {
                call.reject("Unable to obtain access token")
                return
            }

            call.resolve([
                "accessToken": result.accessToken,
                "idToken": result.idToken,
                "scopes": result.scopes
            ])
        }

        loadCurrentAccount(applicationContext: context) { (account) in
            guard !forceInteractive, let currentAccount = account else {
                self.acquireTokenInteractively(applicationContext: context, scopes: scopes, promptType: promptType, ephemeral: ephemeral, loginHint: loginHint, extraQueryParameters: extraQueryParameters, completion: completion)
                return
            }

            self.acquireTokenSilently(applicationContext: context, scopes: scopes, account: currentAccount, promptType: promptType, ephemeral: ephemeral, loginHint: loginHint, extraQueryParameters: extraQueryParameters, completion: completion)
        }
    }

    @objc func logout(_ call: CAPPluginCall) {
        guard let context = createContextFromPluginCall(call) else {
            call.reject("Unable to create context, check logs")
            return
        }

        guard let bridgeViewController = bridge?.viewController else {
            call.reject("Unable to get Capacitor bridge.viewController")
            return
        }

        let ephemeral = call.getBool("preferEphemeralSession") ?? false

        loadCurrentAccount(applicationContext: context) { (account) in
            guard let currentAccount = account else {
                call.reject("Nothing to sign-out from.")
                return
            }

            do {
                let wvParameters = MSALWebviewParameters(authPresentationViewController: bridgeViewController)
                wvParameters.prefersEphemeralWebBrowserSession = ephemeral
                let signoutParameters = MSALSignoutParameters(webviewParameters: wvParameters)
                signoutParameters.signoutFromBrowser = false // set this to true if you also want to signout from browser or webview

                context.signout(with: currentAccount, signoutParameters: signoutParameters, completionBlock: {(_, error) in
                    if let error = error {
                        print("Unable to logout: \(error)")

                        call.reject("Unable to logout")

                        return
                    }

                    call.resolve()
                })
            }
        }
    }

    @objc func logoutAll(_ call: CAPPluginCall) {
        guard let context = createContextFromPluginCall(call) else {
            call.reject("Unable to create context, check logs")
            return
        }

        guard let bridgeViewController = bridge?.viewController else {
            call.reject("Unable to get Capacitor bridge.viewController")
            return
        }

        let ephemeral = call.getBool("preferEphemeralSession") ?? false

        do {
            let accounts = try context.allAccounts()

            if accounts.isEmpty {
                call.resolve()
                return
            }

            let state = LogoutAllState(total: accounts.count)

            accounts.forEach {
                let wvParameters = MSALWebviewParameters(authPresentationViewController: bridgeViewController)
                wvParameters.prefersEphemeralWebBrowserSession = ephemeral
                let signoutParameters = MSALSignoutParameters(webviewParameters: wvParameters)
                signoutParameters.signoutFromBrowser = false // set this to true if you also want to signout from browser or webview

                context.signout(with: $0, signoutParameters: signoutParameters, completionBlock: {(_, error) in
                    if let error = error {
                        print("Unable to logout: \(error)")

                        state.finishWithError {
                            call.reject("Unable to logout")
                        }

                        return
                    }

                    state.finishSuccess {
                        call.resolve()
                    }
                })
            }
        } catch {
            print("Unable to logout: \(error)")

            call.reject("Unable to logout")

            return
        }
    }

    private func createContextFromPluginCall(_ call: CAPPluginCall) -> MSALPublicClientApplication? {
        guard let clientId = call.getString("clientId") else {
            call.reject("Invalid client ID specified.")
            return nil
        }
        let domainHint = call.getString("domainHint")
        let tenant = call.getString("tenant")
        let authorityURL = call.getString("authorityUrl")
        let authorityType = call.getString("authorityType") ?? "AAD"

        if authorityType != "AAD" && authorityType != "B2C" && authorityType != "CIAM" {
            call.reject("authorityType must be one of 'AAD' or 'B2C' or 'CIAM'")
            return nil
        }

        guard let enumAuthorityType = AuthorityType(rawValue: authorityType.lowercased()),
              let context = createContext(
                clientId: clientId, domainHint: domainHint, tenant: tenant, authorityType: enumAuthorityType, customAuthorityURL: authorityURL
              ) else {
            call.reject("Unable to create context, check logs")
            return nil
        }

        return context
    }

    private func createContext(clientId: String, domainHint: String?, tenant: String?, authorityType: AuthorityType, customAuthorityURL: String?) -> MSALPublicClientApplication? {
        guard let authorityURL = URL(string: customAuthorityURL ?? "https://login.microsoftonline.com/\(tenant ?? "common")") else {
            print("Invalid authorityUrl or tenant specified")
            return nil
        }

        do {
            let authority: MSALAuthority
            switch authorityType {
            case .aad:
                authority = try MSALAADAuthority(url: authorityURL)
            case .b2c:
                authority = try MSALB2CAuthority(url: authorityURL)
            case .ciam:
                authority = try MSALCIAMAuthority(url: authorityURL)
            }

            if domainHint != nil {
                print("Warning: domain hint is currently not supported on iOS.")
            }

            let msalConfiguration = MSALPublicClientApplicationConfig(clientId: clientId, redirectUri: nil, authority: authority)
            msalConfiguration.knownAuthorities = [authority]
            return try MSALPublicClientApplication(configuration: msalConfiguration)
        } catch {
            print(error)

            return nil
        }
    }

    typealias AccountCompletion = (MSALAccount?) -> Void

    /// Thread-safe state tracker for `logoutAll`. Ensures the first terminal
    /// callback (success or error) resolves/rejects the call exactly once,
    /// even when sign-out completions arrive concurrently from multiple accounts.
    private final class LogoutAllState {
        private let lock = NSLock()
        private let total: Int
        private var succeeded: Int = 0
        private var finished: Bool = false

        init(total: Int) {
            self.total = total
        }

        func finishSuccess(_ onComplete: () -> Void) {
            lock.lock()
            if finished {
                lock.unlock()
                return
            }

            succeeded += 1
            if succeeded < total {
                lock.unlock()
                return
            }

            finished = true
            lock.unlock()

            onComplete()
        }

        func finishWithError(_ onComplete: () -> Void) {
            lock.lock()
            if finished {
                lock.unlock()
                return
            }

            finished = true
            lock.unlock()

            onComplete()
        }
    }

    func loadCurrentAccount(applicationContext: MSALPublicClientApplication, completion: @escaping AccountCompletion) {
        let msalParameters = MSALParameters()
        msalParameters.completionBlockQueue = DispatchQueue.main

        // Check through multiple accounts in the cache if present
        do {
            let accounts = try applicationContext.allAccounts() // Get all cached accounts
            if accounts.count > 1 {
                let authorityUrl = applicationContext.configuration.authority.url
                for account in accounts {
                    if let tenants = account.tenantProfiles {
                        for tenant in tenants {
                            if let tenantId = tenant.tenantId {
                                // Find first account where authority url matches tenant id
                                if authorityUrl.absoluteString.contains(tenantId) {
                                    completion(account)
                                    return
                                }
                            }
                        }
                    }
                }
                // If no match is found for the authority url (fallback for multi-tenant app registration)
                completion(accounts[0]) // return the first available account
                return
            }
        } catch {
            print("Unable to access cached accounts list")
        }


        applicationContext.getCurrentAccount(with: msalParameters, completionBlock: { (currentAccount, _, error) in
            if let error = error {
                print("Unable to query current account: \(error)")

                completion(nil)

                return
            }

            if let currentAccount = currentAccount {
                completion(currentAccount)

                return
            }

            completion(nil)
        })

    }

    func acquireTokenInteractively(applicationContext: MSALPublicClientApplication, scopes: [String], promptType: MSALPromptType, ephemeral: Bool, loginHint: String?, extraQueryParameters: [String: String]? = nil, completion: @escaping (MSALResult?) -> Void) {
        guard let bridgeViewController = bridge?.viewController else {
            print("Unable to get Capacitor bridge.viewController")

            completion(nil)
            return
        }

        let wvParameters = MSALWebviewParameters(authPresentationViewController: bridgeViewController)
        wvParameters.prefersEphemeralWebBrowserSession = ephemeral
        let parameters = MSALInteractiveTokenParameters(scopes: scopes, webviewParameters: wvParameters)

        parameters.promptType = promptType

        if let loginHint = loginHint, !loginHint.isEmpty {
            parameters.loginHint = loginHint
        }

        if let extraQueryParameters = extraQueryParameters, !extraQueryParameters.isEmpty {
            parameters.extraQueryParameters = extraQueryParameters
        }

        applicationContext.acquireToken(with: parameters) { (result, error) in
            if let error = error {
                print("Token could not be acquired: \(error)")

                completion(nil)
                return
            }

            guard let result = result else {
                print("Empty result found.")

                completion(nil)
                return
            }

            completion(result)
        }
    }

    func acquireTokenSilently(applicationContext: MSALPublicClientApplication, scopes: [String], account: MSALAccount, promptType: MSALPromptType, ephemeral: Bool, loginHint: String?, extraQueryParameters: [String: String]? = nil, completion: @escaping (MSALResult?) -> Void) {
        let parameters = MSALSilentTokenParameters(scopes: scopes, account: account)

        applicationContext.acquireTokenSilent(with: parameters) { (result, error) in

            if let error = error {
                let nsError = error as NSError

                if nsError.domain == MSALErrorDomain {

                    if nsError.code == MSALError.interactionRequired.rawValue {
                        DispatchQueue.main.async {
                            self.acquireTokenInteractively(applicationContext: applicationContext, scopes: scopes, promptType: promptType, ephemeral: ephemeral, loginHint: loginHint, extraQueryParameters: extraQueryParameters, completion: completion)
                        }
                        return
                    }
                }

                print("Unable to acquire token silently: \(error)")

                completion(nil)

                return
            }

            guard let result = result else {
                print("Empty result found.")

                completion(nil)
                return
            }

            completion(result)
        }
    }

    public static func checkAppOpen(url: URL, options: [UIApplication.OpenURLOptionsKey: Any] = [:]) -> Bool {
        MSALPublicClientApplication.handleMSALResponse(
            url, sourceApplication: options[UIApplication.OpenURLOptionsKey.sourceApplication] as? String
        )
    }

    static func appOpenParameters(from notification: Notification) -> (URL, [UIApplication.OpenURLOptionsKey: Any])? {
        guard let payload = notification.object as? [String: Any],
              let url = payload["url"] as? URL else {
            return nil
        }

        let options = payload["options"] as? [UIApplication.OpenURLOptionsKey: Any] ?? [:]
        return (url, options)
    }
}

enum AuthorityType: String {
    case aad
    case b2c
    case ciam
}
