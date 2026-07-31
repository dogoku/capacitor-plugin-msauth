package nl.recognize.msauthplugin;

import android.Manifest;
import android.util.Log;
import android.content.Intent;

import androidx.annotation.Nullable;
import androidx.annotation.NonNull;

import com.getcapacitor.JSArray;
import com.getcapacitor.JSObject;
import com.getcapacitor.Logger;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;
import com.getcapacitor.annotation.Permission;
import com.microsoft.identity.client.*;
import com.microsoft.identity.client.exception.MsalException;
import com.microsoft.identity.client.exception.MsalUiRequiredException;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.net.URLEncoder;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Iterator;
import java.util.ArrayList;
import java.util.Objects;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

@CapacitorPlugin(
    name = "MsAuthPlugin",
    permissions = { @Permission(alias = "network", strings = { Manifest.permission.ACCESS_NETWORK_STATE, Manifest.permission.INTERNET }) }
)
public class MsAuthPlugin extends Plugin {

    private final PublicClientApplicationFactory publicClientApplicationFactory;

    private String tenant;

    private String authority;

    public MsAuthPlugin() {
        this(new DefaultPublicClientApplicationFactory());
    }

    public MsAuthPlugin(PublicClientApplicationFactory publicClientApplicationFactory) {
        this.publicClientApplicationFactory = publicClientApplicationFactory;
    }

    @PluginMethod
    public void login(final PluginCall call) {
        try {
            ISingleAccountPublicClientApplication context = this.createContextFromPluginCall(call);

            if (context == null) {
                call.reject("Context was null");
                return;
            }

            boolean forceInteractive = call.getBoolean("forceInteractive", false);
            String loginHint = call.getString("loginHint", null);

            Prompt prompt = Prompt.SELECT_ACCOUNT;
            if (call.hasOption("prompt")) {
                switch (call.getString("prompt").toLowerCase()) {
                    case "select_account":
                        prompt = Prompt.SELECT_ACCOUNT;
                        break;
                    case "login":
                        prompt = Prompt.LOGIN;
                        break;
                    case "consent":
                        prompt = Prompt.CONSENT;
                        break;
                    case "none":
                        prompt = Prompt.WHEN_REQUIRED;
                        break;
                    case "create":
                        prompt = Prompt.CREATE;
                        break;
                    default:
                        Logger.warn("Unrecognized prompt option: " + call.getString("prompt"));
                        break;
                }
            }

            Map<String, String> extraQueryParameters = null;
            if (call.hasOption("extraQueryParameters")) {
                try {
                    JSObject extraParams = call.getObject("extraQueryParameters");
                    if (extraParams != null) {
                        extraQueryParameters = new HashMap<>();
                        Iterator<String> keys = extraParams.keys();
                        while (keys.hasNext()) {
                            String key = keys.next();
                            extraQueryParameters.put(key, extraParams.getString(key));
                        }
                    }
                } catch (Exception ex) {
                    Logger.warn("Failed to parse extraQueryParameters: " + ex.getMessage());
                }
            }

            this.acquireToken(context, call.getArray("scopes").toList(), prompt, extraQueryParameters, forceInteractive, loginHint, tokenResult -> {
                    if (tokenResult != null) {
                        JSObject result = new JSObject();
                        result.put("accessToken", tokenResult.getAccessToken());
                        result.put("idToken", tokenResult.getIdToken());
                        JSONArray scopes = new JSONArray(Arrays.asList(tokenResult.getScopes()));
                        result.put("scopes", scopes);

                        call.resolve(result);
                    } else {
                        call.reject("Unable to obtain access token");
                    }
                });
        } catch (Exception ex) {
            Logger.error("Unable to login: " + ex.getMessage(), ex);
            call.reject("Unable to fetch access token.");
        }
    }

    @PluginMethod
    public void logout(final PluginCall call) {
        try {
            ISingleAccountPublicClientApplication context = this.createContextFromPluginCall(call);

            if (context == null) {
                call.reject("Context was null");
                return;
            }

            if (context.getCurrentAccount() == null) {
                call.reject("Nothing to sign out from.");
            } else {
                context.signOut(
                    new ISingleAccountPublicClientApplication.SignOutCallback() {
                        @Override
                        public void onSignOut() {
                            call.resolve();
                        }

                        @Override
                        public void onError(@NonNull MsalException ex) {
                            Logger.error("Error occurred during logout", ex);
                            call.reject("Unable to sign out.");
                        }
                    }
                );
            }
        } catch (Exception ex) {
            Logger.error("Exception occurred during logout", ex);
            call.reject("Unable to fetch context.");
        }
    }

    @PluginMethod
    public void logoutAll(final PluginCall call) {
        try {
            final ISingleAccountPublicClientApplication app = this.createContextFromPluginCall(call);
            if (app == null) {
                call.reject("Context was null");
                return;
            }
            // Kick off the loop
            signOutUntilNone(app, call, 3, /*lastAccountId*/ null);
        } catch (Exception ex) {
            Logger.error("Exception occurred during logout", ex);
            call.reject("Unable to fetch context.");
        }
    }


    /**
     * Repeats: getCurrentAccountAsync -> if exists, signOut -> repeat.
     * Stops when no account remains or maxAttempts reached (safety valve).
     */
    private void signOutUntilNone(
            final ISingleAccountPublicClientApplication app,
            final PluginCall call,
            final int attemptsLeft,
            @Nullable final String lastAccountId
    ) {
        if (attemptsLeft <= 0) {
            call.reject("Sign-out loop exceeded attempts; possible broker issue.");
            return;
        }

        app.getCurrentAccountAsync(new ISingleAccountPublicClientApplication.CurrentAccountCallback() {
            @Override public void onAccountLoaded(@Nullable IAccount activeAccount) {
                if (activeAccount == null) {
                    // We're done — no more accounts surfacing as current.
                    call.resolve();
                    return;
                }

                // Optional: detect if we’re stuck seeing the same account repeatedly
                final String currentId = safeAccountId(activeAccount);
                if (lastAccountId != null && lastAccountId.equals(currentId)) {
                    Logger.warn("Same account still present after sign-out attempt.");
                }

                // Sign out this one, then check again
                app.signOut(new ISingleAccountPublicClientApplication.SignOutCallback() {
                    @Override public void onSignOut() {
                        // After sign-out, immediately re-check
                        signOutUntilNone(app, call, attemptsLeft - 1, currentId);
                    }

                    @Override public void onError(@NonNull MsalException ex) {
                        Logger.error("Error during sign-out", ex);
                        call.reject("Unable to sign out.");
                    }
                });
            }

            @Override public void onAccountChanged(@Nullable IAccount prior, @Nullable IAccount current) {
                // Not needed for this flow
            }

            @Override public void onError(@NonNull MsalException exception) {
                Logger.error("Error fetching current account", exception);
                call.reject("Unable to fetch current account.");
            }
        });
    }

    private @Nullable String safeAccountId(@NonNull IAccount a) {
        try { return a.getId(); } catch (Throwable t) { return null; }
    }

    protected String getAuthorityUrl(ISingleAccountPublicClientApplication context) {
        return context.getConfiguration().getDefaultAuthority().getAuthorityURL().toString();
    }

    private void acquireToken(
        ISingleAccountPublicClientApplication context,
        List<String> scopes,
        Prompt prompt,
        Map<String, String> extraQueryParameters,
        boolean forceInteractive,
        String loginHint,
        final TokenResultCallback callback
    ) throws MsalException, InterruptedException {
        String authorityUrl = getAuthorityUrl(context);

        ICurrentAccountResult result = context.getCurrentAccount();
        if (!forceInteractive && result.getCurrentAccount() != null) {
            try {
                IAccount currAccount = result.getCurrentAccount();
                Map<String, ?> claims = Objects.requireNonNull(currAccount.getClaims());
                String currPolicy = claims.containsKey("tfp") ?
                        (String) claims.get("tfp") :
                        (String) claims.get("trustFrameworkPolicy");
                String currUrl = this.authority + "/" + this.tenant + "/" + currPolicy;
                if (!authorityUrl.equals(currUrl)) {
                    Logger.info("using current account authority url, due to mismatch. This is probably due to 2FA/Biometric");
                    Logger.info("GivenURL: " + authorityUrl);
                    Logger.info("CurrentURL: " + currUrl);

                    authorityUrl = currUrl;
                }
            } catch (NullPointerException ex) {
                Logger.error("no authority found");
            }

            try {
                Logger.info("Starting silent login flow");
                AcquireTokenSilentParameters.Builder builder = new AcquireTokenSilentParameters.Builder()
                    .withScopes(scopes)
                    .fromAuthority(authorityUrl)
                    .forAccount(result.getCurrentAccount());

                AcquireTokenSilentParameters parameters = builder.build();
                IAuthenticationResult silentAuthResult = context.acquireTokenSilent(parameters);
                IAccount account = silentAuthResult.getAccount();

                TokenResult tokenResult = new TokenResult();
                tokenResult.setAccessToken(silentAuthResult.getAccessToken());
                tokenResult.setIdToken(account.getIdToken());
                tokenResult.setScopes(silentAuthResult.getScope());

                callback.tokenReceived(tokenResult);

                return;
            } catch (MsalUiRequiredException ex) {
                Logger.error("Silent login failed", ex);
            }
        }

        Logger.info("Starting interactive login flow");
        IAccount acc = result.getCurrentAccount();

        String username = "";
        String primaryEmail = "";

        if (acc != null) {
            username = acc.getUsername();

            Map<String, ?> claims = acc.getClaims();
            if (claims != null) {
                Object emailsClaim = claims.get("emails");
                List<String> emails = new ArrayList<String>();

                if (emailsClaim instanceof List<?>) {
                    List<?> emailList = (List<?>) emailsClaim;

                    for (Object item : emailList) {
                        if (item instanceof String) {
                            emails.add((String) item);
                        }
                    }
                } else if (emailsClaim instanceof String) {
                    emails.add((String) emailsClaim);
                }

                if (!emails.isEmpty()) {
                    primaryEmail = emails.get(0);
                }
            }
        }

        String defaultHint = username.equalsIgnoreCase("missing from response token") ? primaryEmail : username;

        AcquireTokenParameters.Builder params = new AcquireTokenParameters.Builder()
            .startAuthorizationFromActivity(this.getActivity())
            .withScopes(scopes)
            .withPrompt(prompt)
            .withCallback(
                new AuthenticationCallback() {
                    @Override
                    public void onCancel() {
                        Logger.info("Login cancelled");
                        stopAuthForegroundService();
                        callback.tokenReceived(null);
                    }

                    @Override
                    public void onSuccess(IAuthenticationResult authenticationResult) {
                        Logger.info("Login successful");
                        stopAuthForegroundService();

                        TokenResult tokenResult = new TokenResult();

                        IAccount account = authenticationResult.getAccount();
                        tokenResult.setAccessToken(authenticationResult.getAccessToken());
                        tokenResult.setIdToken(account.getIdToken());
                        tokenResult.setScopes(authenticationResult.getScope());

                        callback.tokenReceived(tokenResult);
                    }

                    @Override
                    public void onError(MsalException ex) {
                        Logger.error("Unable to acquire token interactively", ex);
                        stopAuthForegroundService();
                        callback.tokenReceived(null);
                    }
                }
            );

        if (extraQueryParameters != null && !extraQueryParameters.isEmpty()) {
            params.withAuthorizationQueryStringParameters(
                new ArrayList<>(extraQueryParameters.entrySet())
            );
        }

        if (loginHint != null || result.getCurrentAccount() != null) {
            // Set loginHint otherwise MSAL throws an exception because of mismatched account
            params.withLoginHint(loginHint != null ? loginHint : defaultHint);
        }

        startAuthForegroundService();
        context.acquireToken(params.build());
    }

    private ISingleAccountPublicClientApplication createContextFromPluginCall(PluginCall call)
        throws MsalException, InterruptedException, IOException, JSONException {
        String clientId = call.getString("clientId");
        String domainHint = call.getString("domainHint");
        String tenant = call.getString("tenant");
        String keyHash = call.getString("keyHash");
        String authorityTypeString = call.getString("authorityType", AuthorityType.AAD.name());
        String authorityUrl = call.getString("authorityUrl");
        Boolean brokerRedirectUriRegistered = call.getBoolean("brokerRedirectUriRegistered", false);
        JSArray knownAuthorities = call.getArray("knownAuthorities");

        if (keyHash == null || keyHash.length() == 0) {
            call.reject("Invalid key hash specified.");
            return null;
        }

        AuthorityType authorityType;
        if (AuthorityType.AAD.name().equals(authorityTypeString)) {
            authorityType = AuthorityType.AAD;
        } else if (AuthorityType.B2C.name().equals(authorityTypeString)) {
            authorityType = AuthorityType.B2C;
        } else if (AuthorityType.CIAM.name().equals(authorityTypeString)) {
            authorityType = AuthorityType.CIAM;
        } else {
            call.reject("Invalid authorityType specified. Only AAD, B2C and CIAM are supported.");
            return null;
        }

        ISingleAccountPublicClientApplication app = this.createContext(
            clientId, domainHint, tenant, authorityType, authorityUrl, keyHash, brokerRedirectUriRegistered
        );

        this.tenant = tenant;
        if (knownAuthorities != null && knownAuthorities.length() > 0) {
            this.authority = knownAuthorities.getString(0);
        } else if (authorityUrl != null && authorityUrl.length() > 0) {
            // Derive the host from the supplied authorityUrl (strip any path).
            try {
                java.net.URL parsed = new java.net.URL(authorityUrl);
                this.authority = parsed.getProtocol() + "://" + parsed.getHost();
            } catch (java.net.MalformedURLException ex) {
                Logger.warn("Unable to parse authorityUrl for authority fallback: " + authorityUrl);
                this.authority = "https://login.microsoftonline.com";
            }
        } else {
            this.authority = "https://login.microsoftonline.com";
        }

        if (!this.authority.startsWith("https://")) {
            this.authority = "https://" + this.authority;
        }

        return app;
    }

    private ISingleAccountPublicClientApplication createContext(
        String clientId,
        String domainHint,
        String tenant,
        AuthorityType authorityType,
        String customAuthorityUrl,
        String keyHash,
        Boolean brokerRedirectUriRegistered
    ) throws MsalException, InterruptedException, IOException, JSONException {
        String tenantId = (tenant != null ? tenant : "common");
        String authorityUrl = customAuthorityUrl != null ? customAuthorityUrl : "https://login.microsoftonline.com/" + tenantId;
        String urlEncodedKeyHash = URLEncoder.encode(keyHash, "UTF-8");
        String redirectUri = "msauth://" + getActivity().getApplicationContext().getPackageName() + "/" + urlEncodedKeyHash;

        JSONObject configFile = new JSONObject();
        JSONObject authorityConfig = new JSONObject();

        switch (authorityType) {
            case AAD:
                authorityConfig.put("type", AuthorityType.AAD.name());
                authorityConfig.put("authority_url", authorityUrl);
                authorityConfig.put("audience", (new JSONObject()).put("type", "AzureADMultipleOrgs").put("tenant_id", tenantId));
                configFile.put("broker_redirect_uri_registered", brokerRedirectUriRegistered);
                break;
            case B2C:
                authorityConfig.put("type", AuthorityType.B2C.name());
                authorityConfig.put("authority_url", authorityUrl);
                authorityConfig.put("default", "true");
                break;
            case CIAM:
                authorityConfig.put("type", AuthorityType.CIAM.name()).put("authority_url", authorityUrl);
                break;
        }

        configFile.put("client_id", clientId);
        configFile.put("domain_hint", domainHint);
        configFile.put("authorization_user_agent", "DEFAULT");
        configFile.put("redirect_uri", redirectUri);
        configFile.put("account_mode", "SINGLE");
        configFile.put("authorities", (new JSONArray()).put(authorityConfig));

        File config = writeJSONObjectConfig(configFile);
        ISingleAccountPublicClientApplication app = publicClientApplicationFactory.createSingleAccountPublicClientApplication(
            getContext().getApplicationContext(),
            config
        );

        if (!config.delete()) {
            Logger.warn("Warning! Unable to delete config file.");
        }

        return app;
    }

    private File writeJSONObjectConfig(JSONObject data) throws IOException {
        File config = new File(getActivity().getFilesDir() + "auth_config.json");

        try (FileWriter writer = new FileWriter(config, false)) {
            writer.write(data.toString());
            writer.flush();
        }

        return config;
    }

    private void startAuthForegroundService() {
        try {
            Intent svcIntent = new Intent(getContext(), MsalAuthForegroundService.class);
            androidx.core.content.ContextCompat.startForegroundService(getContext(), svcIntent);
        } catch (Exception ex) {
            Logger.warn("Unable to start auth foreground service: " + ex.getMessage());
        }
    }

    private void stopAuthForegroundService() {
        try {
            getContext().stopService(new Intent(getContext(), MsalAuthForegroundService.class));
        } catch (Exception ex) {
            Logger.warn("Unable to stop auth foreground service: " + ex.getMessage());
        }
    }
}
