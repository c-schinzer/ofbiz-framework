/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.ofbiz.webapp.control;

import java.sql.Timestamp;
import java.time.Instant;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Calendar;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

import javax.servlet.ServletContext;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.ws.rs.core.HttpHeaders;

import com.auth0.jwk.Jwk;
import com.auth0.jwk.JwkException;
import com.auth0.jwk.JwkProvider;
import com.auth0.jwk.JwkProviderBuilder;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.ofbiz.base.util.Debug;
import org.apache.ofbiz.base.util.StringUtil;
import org.apache.ofbiz.base.util.UtilDateTime;
import org.apache.ofbiz.base.util.UtilHttp;
import org.apache.ofbiz.base.util.UtilMisc;
import org.apache.ofbiz.base.util.UtilProperties;
import org.apache.ofbiz.base.util.UtilValidate;
import org.apache.ofbiz.entity.Delegator;
import org.apache.ofbiz.entity.DelegatorFactory;
import org.apache.ofbiz.entity.GenericEntityException;
import org.apache.ofbiz.entity.GenericValue;
import org.apache.ofbiz.entity.util.EntityQuery;
import org.apache.ofbiz.entity.util.EntityUtilProperties;
import org.apache.ofbiz.service.GenericServiceException;
import org.apache.ofbiz.service.LocalDispatcher;
import org.apache.ofbiz.service.ModelService;
import org.apache.ofbiz.service.ServiceUtil;
import org.apache.ofbiz.webapp.WebAppUtil;

import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTCreator;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.exceptions.JWTVerificationException;
import com.auth0.jwt.interfaces.Claim;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.auth0.jwt.interfaces.Verification;


/**
 * This class manages the single sign-on authentication through JWT tokens between OFBiz applications.
 */
public class JWTManager {
    private static final String MODULE = JWTManager.class.getName();
    private static final String OFBIZ_ISSUER = "ApacheOFBiz";
    private static final ObjectMapper JSON_MAPPER = new ObjectMapper();
    private static final Map<String, JwkProvider> JWK_PROVIDERS = new ConcurrentHashMap<>();
    private static final Map<String, String> DISCOVERED_JWKS_URLS = new ConcurrentHashMap<>();

    /**
     * OFBiz controller preprocessor event.
     * The method is designed to be used in a chain of controller preprocessor event: it always returns "success"
     * even when the Authorization token is missing or the Authorization fails.
     * This in order to move the processing to the next event in the chain.
     * This works in a similar same way than externalLoginKey but between 2 servers on 2 different domains,
     * not 2 webapps on the same server.
     * The OFBiz internal Single Sign On (SSO) is ensured by a JWT token,
     * then all is handled as normal by a session on the reached server.
     * The servers may or may not share a database but the 2 loginUserIds must be the same.
     * In case of a multitenancy usage, the tenant is verified.
     * @param request The HTTPRequest object for the current request
     * @param response The HTTPResponse object for the current request
     * @return String  always "success"
     */
    public static String checkJWTLogin(HttpServletRequest request, HttpServletResponse response) {
        Delegator delegator = (Delegator) request.getAttribute("delegator");

        if (!"true".equals(EntityUtilProperties.getPropertyValue("security", "security.internal.sso.enabled", "false", delegator))) {
            if (Debug.verboseOn()) {
                Debug.logVerbose("Internal single sign on is disabled.", MODULE);
            }
            return "success";
        }

        // we are only interested in the header entry "Authorization" containing "Bearer <token>"
        String jwtToken = getHeaderAuthBearerToken(request);
        if (jwtToken == null) {
            // No Authorization header, no need to continue.
            Debug.logVerbose("JWT token is null.", MODULE);
            return "success";
        }

        Map<String, Object> claims = validateJwtToken(jwtToken, delegator);
        if (claims.containsKey(ModelService.ERROR_MESSAGE)) {
            // The JWT is wrong somehow, stop the process, details are in log
            Debug.logError("An error happened with the claims retrieval from JWT", MODULE);
            return "success";
        }

        // get userLoginId from the token and retrieve the corresponding userLogin from the database
        GenericValue userLogin = getUserlogin(delegator, claims);
        if (userLogin != null && !LoginWorker.isUserLoginActive(userLogin)) {
            Debug.logWarning("The user login " + userLogin.getString("userLoginId")
                    + " of the JWT token is disabled, no single sign on user login possible.", MODULE);
            return "success";
        }

        if (UtilValidate.isNotEmpty(userLogin)) {
            // check userLogin base permission and if it is enabled
            Debug.logVerbose("Set UserLogin on Session: " + userLogin, MODULE);
            request.getSession().setAttribute("userLogin", userLogin);
            userLogin = LoginWorker.checkLogout(request, response);
        }

        if (userLogin == null) {
            // No UserLogin GenericValue could be retrieved, stop the process, details are in log
            Debug.logVerbose("No UserLogin found from Claims", MODULE);
            return "success";
        }

        checkTenant(request, response, delegator, userLogin);

        if (!storeUserlogin(userLogin)) {
            // We could not store the UserLogin GenericValue (very unlikely), stop the process, details are in log
            Debug.logVerbose("UserLogin could not be stored: " + userLogin, MODULE);
            return "success";
        }

        LoginWorker.doBasicLogin(userLogin, request, response);
        Debug.logVerbose("Basic Login completed", MODULE);
        return "success";
    }

    /**
     * Get the JWT secret key from database or security.properties.
     * @param delegator the delegator
     * @return the JWT secret key
     */
    public static String getJWTKey(Delegator delegator) {
        return getJWTKey(delegator, null);
    }

    /**
     * Get the JWT secret key from database or security.properties.
     * @param delegator the delegator
     * @return the JWT secret key
     */

    public static String getJWTKey(Delegator delegator, String salt) {
        String key = UtilProperties.getPropertyValue("security", "security.token.key");
        if (key.length() < 64) { // The key must be 512 bits (ie 64 chars)  as we use HMAC512 to create the token, cf. OFBIZ-12724
            throw new SecurityException("The JWT secret key is too short. It must be at least 512 bites.");
        }
        if (salt != null) {
            return StringUtil.toHexString(salt.getBytes()) + key;
        }
        return key;
    }

     /**
     * Get the authentication token based for user
     * This takes OOTB username/password and if user is authenticated it will generate the JWT token using a secret key.
     * @param request the http request in which the authentication token is searched and stored
     * @return the authentication token
     */
    public static String getAuthenticationToken(HttpServletRequest request, HttpServletResponse response) {
        LocalDispatcher dispatcher = (LocalDispatcher) request.getAttribute("dispatcher");
        Delegator delegator = (Delegator) request.getAttribute("delegator");

        String username;
        String password;

        if (UtilValidate.isNotEmpty(request.getAttribute("USERNAME"))) {
            username = (String) request.getAttribute("USERNAME");
        } else {
            username = request.getParameter("USERNAME");
        }
        if (UtilValidate.isNotEmpty(request.getAttribute("PASSWORD"))) {
            password = (String) request.getAttribute("PASSWORD");
        } else {
            password = request.getParameter("PASSWORD");
        }

        if (UtilValidate.isEmpty(username) || UtilValidate.isEmpty(password)) {
            request.setAttribute("_ERROR_MESSAGE_", "Username / Password can not be empty");
            Debug.logError("UserName / Password can not be empty", MODULE);
            return "error";
        }
        Map<String, Object> result;
        try {
            result = dispatcher.runSync("userLogin", UtilMisc.toMap("login.username", username, "login.password", password,
                    "locale", UtilHttp.getLocale(request)));
        } catch (GenericServiceException e) {
            Debug.logError(e, "Error calling userLogin service", MODULE);
            request.setAttribute("_ERROR_MESSAGE_", e.getMessage());
            return "error";
        }
        if (!ServiceUtil.isSuccess(result)) {
            Debug.logError(ServiceUtil.getErrorMessage(result), MODULE);
            request.setAttribute("_ERROR_MESSAGE_", ServiceUtil.getErrorMessage(result));
            return "error";
        }
        GenericValue userLogin = (GenericValue) result.get("userLogin");

        String userLoginId = userLogin.getString("userLoginId");
        String token = createJwt(delegator, UtilMisc.toMap("userLoginId", userLoginId, "sub", userLoginId));
        if (token == null) {
            Debug.logError("Unable to generate token", MODULE);
            request.setAttribute("_ERROR_MESSAGE_", "Unable to generate token");
            return "error";
        }
        request.setAttribute("token", token);
        return "success";
    }

    /**
     * Gets the authentication token from the "Authorization" header if it is
     * in the form {@code Bearer <token>}.
     * Public for API access from third party code.
     * @param request the request to get the token from
     * @return the bare JWT token
     */
    public static String getHeaderAuthBearerToken(HttpServletRequest request) {

        String headerAuthValue = request.getHeader(HttpHeaders.AUTHORIZATION);
        String bearerPrefix = "Bearer ";

        if (UtilValidate.isEmpty(headerAuthValue) || !headerAuthValue.startsWith(bearerPrefix)) {
            return null;
        }

        // remove prefix and any leading/trailing spaces and return the bare token
        return headerAuthValue.replaceFirst(bearerPrefix, "").trim();
    }

    /** Validates the provided token using the secret key.
     * If the token is valid it will get the conteined claims and return them.
     * If token validation failed it will return an error.
     * Public for API access from third party code.
     * @param jwtToken the JWT token
     * @param key the server side key to verify the signature
     * @return Map of the claims contained in the token or an error
     */
    public static Map<String, Object> validateToken(String jwtToken, String key) {
        if (UtilValidate.isEmpty(jwtToken) || UtilValidate.isEmpty(key)) {
            String msg = "JWT token or key can not be empty.";
            Debug.logError(msg, MODULE);
            return ServiceUtil.returnError(msg);
        }
        try {
            return verifyToken(jwtToken, Algorithm.HMAC512(key), OFBIZ_ISSUER, null, true);
        } catch (JWTVerificationException e) {
            return tokenValidationError(e.getMessage());
        }
    }

    /**
     * Validates an OFBiz-issued or configured external JWT without a user-specific key salt.
     * @param delegator the delegator used to retrieve issuer configuration
     * @param jwtToken the token to validate
     * @return the validated claims or an error map
     */
    public static Map<String, Object> validateToken(Delegator delegator, String jwtToken) {
        if (UtilValidate.isEmpty(jwtToken)) {
            return tokenValidationError("JWT token can not be empty.");
        }
        try {
            DecodedJWT decodedJWT = JWT.decode(jwtToken);
            String issuer = decodedJWT.getIssuer();
            if (OFBIZ_ISSUER.equals(issuer)) {
                return validateToken(jwtToken, getJWTKey(delegator));
            }
            TrustedIssuer trustedIssuer = findTrustedIssuer(delegator, issuer);
            if (trustedIssuer == null) {
                return tokenValidationError("JWT token issuer is not trusted.");
            }
            return validateExternalToken(jwtToken, decodedJWT, trustedIssuer);
        } catch (JWTVerificationException e) {
            return tokenValidationError(e.getMessage());
        } catch (Exception e) {
            Debug.logError(e, "Unable to validate JWT token.", MODULE);
            return tokenValidationError("Unable to validate JWT token.");
        }
    }

    /**
     * Validates the provided token using a salt to recreate the key from the secret
     * If the token is valid it will get the contained claims and return them.
     * If token validation failed it will return an error.
     * @param delegator
     * @param jwtToken
     * @param keySalt
     * @return Map of the claims contained in the token or an error
     */
    public static Map<String, Object> validateToken(Delegator delegator, String jwtToken, String keySalt) {
        if (UtilValidate.isEmpty(keySalt)) {
            return validateToken(delegator, jwtToken);
        }
        return validateToken(jwtToken, JWTManager.getJWTKey(delegator, keySalt));
    }

    private static Map<String, Object> validateExternalToken(String jwtToken, DecodedJWT decodedJWT, TrustedIssuer issuer)
            throws Exception {
        return validateExternalToken(jwtToken, decodedJWT, issuer, getJwkProvider(resolveJwksUrl(issuer)));
    }

    static Map<String, Object> validateExternalToken(String jwtToken, DecodedJWT decodedJWT, TrustedIssuer issuer,
            JwkProvider jwkProvider) throws JwkException {
        if (!issuer.algorithms.contains(decodedJWT.getAlgorithm())) {
            return tokenValidationError("JWT token uses an algorithm not allowed for its issuer.");
        }

        String keyId = decodedJWT.getKeyId();
        if (UtilValidate.isEmpty(keyId)) {
            return tokenValidationError("JWT token has no key ID.");
        }
        Jwk jwk = jwkProvider.get(keyId);
        String verificationError = "JWT token signature is invalid.";
        for (String configuredAlgorithm : issuer.algorithms) {
            Map<String, Object> claims;
            try {
                Algorithm algorithm = getConfiguredAlgorithm(configuredAlgorithm, jwk);
                claims = verifyToken(jwtToken, algorithm, issuer.issuer, issuer.audience, false);
            } catch (JWTVerificationException e) {
                verificationError = e.getMessage();
                continue;
            }
            if (ServiceUtil.isError(claims)) {
                return claims;
            }
            Object identity = claims.get(issuer.userClaim);
            if (!(identity instanceof String) || UtilValidate.isEmpty(identity)) {
                return tokenValidationError("JWT token does not contain its configured user identity claim.");
            }
            claims.put("userLoginId", identity);
            return claims;
        }
        return tokenValidationError(verificationError);
    }

    private static Map<String, Object> verifyToken(String jwtToken, Algorithm algorithm, String issuer,
            String audience, boolean ofbizToken) {
        Verification verifierBuilder = JWT.require(algorithm).withIssuer(issuer);
        if (UtilValidate.isNotEmpty(audience)) {
            verifierBuilder.withAudience(audience);
        }
        DecodedJWT jwt = verifierBuilder.build().verify(jwtToken);
        Map<String, Object> claims = new HashMap<>();
        for (Map.Entry<String, Claim> entry : jwt.getClaims().entrySet()) {
            claims.put(entry.getKey(), entry.getValue().as(Object.class));
        }
        if (!hasValidRegisteredClaimTypes(claims)) {
            return tokenValidationError("JWT contains a registered claim with an invalid value type.");
        }
        if (ofbizToken && hasConflictingUserLoginIdClaims(claims)) {
            return tokenValidationError("JWT contains conflicting subject and userLoginId claims.");
        }
        return claims;
    }

    private static TrustedIssuer findTrustedIssuer(Delegator delegator, String issuer) {
        String aliases = EntityUtilProperties.getPropertyValue("security", "security.token.trusted.issuers", "", delegator);
        if (UtilValidate.isEmpty(issuer) || UtilValidate.isEmpty(aliases)) {
            return null;
        }
        for (String alias : aliases.split(",")) {
            String name = alias.trim();
            if (!name.matches("[A-Za-z0-9._-]+")) {
                Debug.logError("Invalid trusted JWT issuer alias in security.token.trusted.issuers.", MODULE);
                continue;
            }
            String prefix = "security.token.issuer." + name + ".";
            String configuredIssuer = EntityUtilProperties.getPropertyValue("security", prefix + "iss", "", delegator);
            if (!issuer.equals(configuredIssuer)) {
                continue;
            }
            String audience = EntityUtilProperties.getPropertyValue("security", prefix + "audience", "", delegator);
            String algorithms = EntityUtilProperties.getPropertyValue("security", prefix + "algorithms", "", delegator);
            String userClaim = EntityUtilProperties.getPropertyValue("security", prefix + "user.claim", "sub", delegator);
            String jwksUrl = EntityUtilProperties.getPropertyValue("security", prefix + "jwks.url", "", delegator);
            if (UtilValidate.isEmpty(audience) || UtilValidate.isEmpty(algorithms)) {
                Debug.logError("Trusted JWT issuer " + name + " requires audience and algorithms configuration.", MODULE);
                return null;
            }
            List<String> configuredAlgorithms = java.util.Arrays.stream(algorithms.split(","))
                    .map(String::trim)
                    .filter(UtilValidate::isNotEmpty)
                    .distinct()
                    .toList();
            if (configuredAlgorithms.isEmpty() || configuredAlgorithms.stream().anyMatch(alg -> !isSupportedAlgorithm(alg))) {
                Debug.logError("Trusted JWT issuer " + name + " has an unsupported signing algorithm configured.", MODULE);
                return null;
            }
            if (!isHttpsIssuer(configuredIssuer)) {
                Debug.logError("Trusted JWT issuer " + name + " must use HTTPS.", MODULE);
                return null;
            }
            return new TrustedIssuer(configuredIssuer, audience.trim(), configuredAlgorithms, userClaim.trim(), jwksUrl.trim());
        }
        return null;
    }

    private static boolean isSupportedAlgorithm(String algorithm) {
        return List.of("RS256", "RS384", "RS512", "ES256", "ES384", "ES512").contains(algorithm);
    }

    private static Algorithm getConfiguredAlgorithm(String algorithm, Jwk jwk) throws JwkException {
        if (algorithm.startsWith("RS")) {
            if (!(jwk.getPublicKey() instanceof RSAPublicKey)) {
                throw new IllegalArgumentException("The configured RSA algorithm requires an RSA JWK.");
            }
            RSAPublicKey publicKey = (RSAPublicKey) jwk.getPublicKey();
            switch (algorithm) {
            case "RS256":
                return Algorithm.RSA256(publicKey, null);
            case "RS384":
                return Algorithm.RSA384(publicKey, null);
            case "RS512":
                return Algorithm.RSA512(publicKey, null);
            default:
                throw new IllegalArgumentException("Unsupported configured JWT algorithm.");
            }
        }
        if (algorithm.startsWith("ES")) {
            if (!(jwk.getPublicKey() instanceof ECPublicKey)) {
                throw new IllegalArgumentException("The configured ECDSA algorithm requires an EC JWK.");
            }
            ECPublicKey publicKey = (ECPublicKey) jwk.getPublicKey();
            switch (algorithm) {
            case "ES256":
                return Algorithm.ECDSA256(publicKey, null);
            case "ES384":
                return Algorithm.ECDSA384(publicKey, null);
            case "ES512":
                return Algorithm.ECDSA512(publicKey, null);
            default:
                throw new IllegalArgumentException("Unsupported configured JWT algorithm.");
            }
        }
        throw new IllegalArgumentException("Unsupported configured JWT algorithm.");
    }

    private static JwkProvider getJwkProvider(String jwksUrl) throws Exception {
        URL url = requireHttpsUrl(jwksUrl);
        return JWK_PROVIDERS.computeIfAbsent(url.toExternalForm(), key -> new JwkProviderBuilder(url)
                .cached(10, 24, TimeUnit.HOURS)
                .rateLimited(10, 1, TimeUnit.MINUTES)
                .build());
    }

    private static String discoverJwksUrl(String issuer) {
        HttpURLConnection connection = null;
        try {
            URI issuerUri = URI.create(issuer);
            if (!"https".equalsIgnoreCase(issuerUri.getScheme()) || issuerUri.getHost() == null) {
                throw new IllegalArgumentException("Configured JWT issuer must use HTTPS.");
            }
            String base = issuer.endsWith("/") ? issuer.substring(0, issuer.length() - 1) : issuer;
            URL discoveryUrl = requireHttpsUrl(base + "/.well-known/openid-configuration");
            connection = (HttpURLConnection) discoveryUrl.openConnection();
            connection.setConnectTimeout(5000);
            connection.setReadTimeout(5000);
            connection.setInstanceFollowRedirects(false);
            connection.setRequestProperty("Accept", "application/json");
            if (connection.getResponseCode() != HttpURLConnection.HTTP_OK) {
                throw new IllegalStateException("OpenID configuration endpoint returned HTTP " + connection.getResponseCode());
            }
            JsonNode metadata = JSON_MAPPER.readTree(connection.getInputStream());
            if (!issuer.equals(metadata.path("issuer").asText())) {
                throw new IllegalArgumentException("OpenID configuration issuer does not match configured issuer.");
            }
            String jwksUrl = metadata.path("jwks_uri").asText();
            requireHttpsUrl(jwksUrl);
            return jwksUrl;
        } catch (Exception e) {
            throw new IllegalStateException("Unable to discover JWKS URL for configured issuer.", e);
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    private static URL requireHttpsUrl(String value) throws Exception {
        URI uri = URI.create(value);
        URL url = uri.toURL();
        if (!"https".equalsIgnoreCase(url.getProtocol()) || url.getHost() == null
                || uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new IllegalArgumentException("JWT issuer metadata and JWKS URLs must use HTTPS.");
        }
        return url;
    }

    private static boolean isHttpsIssuer(String issuer) {
        try {
            URI issuerUri = URI.create(issuer);
            return "https".equalsIgnoreCase(issuerUri.getScheme()) && issuerUri.getHost() != null
                    && issuerUri.getRawUserInfo() == null && issuerUri.getRawQuery() == null && issuerUri.getRawFragment() == null;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static String resolveJwksUrl(TrustedIssuer issuer) {
        if (UtilValidate.isNotEmpty(issuer.jwksUrl)) {
            return issuer.jwksUrl;
        }
        return DISCOVERED_JWKS_URLS.computeIfAbsent(issuer.issuer, JWTManager::discoverJwksUrl);
    }

    private static Map<String, Object> tokenValidationError(String message) {
        Debug.logError(message, MODULE);
        return ServiceUtil.returnError(message);
    }

    static final class TrustedIssuer {
        private final String issuer;
        private final String audience;
        private final List<String> algorithms;
        private final String userClaim;
        private final String jwksUrl;

        TrustedIssuer(String issuer, String audience, List<String> algorithms, String userClaim, String jwksUrl) {
            this.issuer = issuer;
            this.audience = audience;
            this.algorithms = algorithms;
            this.userClaim = userClaim;
            this.jwksUrl = jwksUrl;
        }
    }

    /**
     * Create and return a JWT token using the claims of the provided map and the configured expiration time.
     * @param delegator the delegator
     * @param claims the map containing the JWT claims
     * @return a JWT token
     */
    public static String createJwt(Delegator delegator, Map<String, ?> claims) {
        int expirationTime = Integer.parseInt(EntityUtilProperties.getPropertyValue("security", "security.jwt.token.expireTime", "1800", delegator));
        return createJwt(delegator, claims, expirationTime);
    }

    /** Create and return a JWT token using the claims of the provided map and the provided expiration time.
     * @param delegator
     * @param claims the map containing the JWT claims
     * @param expireTime the expiration time in seconds
     * @return a JWT token
     */
    public static String createJwt(Delegator delegator, Map<String, ?> claims, int expireTime) {
        return createJwt(delegator, claims, null, expireTime);
    }

    /** Create and return a JWT token using the claims of the provided map and the provided expiration time.
     * @param delegator
     * @param claims the map containing the JWT claims
     * @param keySalt salt to use as prefix on the encrypt key
     * @param expireTime the expiration time in seconds
     * @return a JWT token
     */
    public static String createJwt(Delegator delegator, Map<String, ?> claims, String keySalt, int expireTime) {
        if (expireTime <= 0) {
            expireTime = Integer.parseInt(EntityUtilProperties.getPropertyValue("security", "security.jwt.token.expireTime", "1800", delegator));
        }

        String key = JWTManager.getJWTKey(delegator, keySalt);

        Calendar cal = Calendar.getInstance();
        Timestamp now = UtilDateTime.nowTimestamp();
        cal.setTimeInMillis(now.getTime());
        cal.add(Calendar.SECOND, expireTime);

        JWTCreator.Builder builder = JWT.create()
                .withIssuedAt(now)
                .withExpiresAt(cal.getTime())
                .withIssuer("ApacheOFBiz");
        for (Map.Entry<String, ?> entry : claims.entrySet()) {
            addClaim(builder, entry.getKey(), entry.getValue());
        }
        Object legacyUserLoginId = claims.get("userLoginId");
        Object subject = claims.get("sub");
        if (legacyUserLoginId instanceof String) {
            if (subject instanceof String && !legacyUserLoginId.equals(subject)) {
                throw new IllegalArgumentException("OFBiz JWT subject and userLoginId claims must match.");
            }
            if (subject == null) {
                builder.withSubject((String) legacyUserLoginId);
            }
        }

        return builder.sign(Algorithm.HMAC512(key));
    }

    /**
     * Checks it's the right tenant in case username and password are the same in different tenants
     * If not, sets the necessary session attributes
     * @param request The HTTPRequest object for the current request
     * @param response The HTTPResponse object for the current request
     * @param delegator The current delegator
     * @param userLogin The GenericValue object of userLogin to check
     */
    private static void checkTenant(HttpServletRequest request, HttpServletResponse response, Delegator delegator,
            GenericValue userLogin) {

        String oldDelegatorName = delegator.getDelegatorName();
        ServletContext servletContext = request.getSession().getServletContext();
        if (!oldDelegatorName.equals(userLogin.getDelegator().getDelegatorName())) {
            delegator = DelegatorFactory.getDelegator(userLogin.getDelegator().getDelegatorName());
            LocalDispatcher dispatcher = WebAppUtil.makeWebappDispatcher(servletContext, delegator);
            LoginWorker.setWebContextObjects(request, response, delegator, dispatcher);
        }
    }

    /**
     * Stores the userLogin in DB. If it fails log an error message
     * @param userLogin The userLogin GenericValue to store
     * @return boolean True if it works, log an error message if it fails
     */
    private static boolean storeUserlogin(GenericValue userLogin) {
        String enabled = userLogin.getString("enabled");
        if (enabled == null || "Y".equals(enabled)) {
            userLogin.set("hasLoggedOut", "N");
            try {
                userLogin.store();
            } catch (GenericEntityException e) {
                Debug.logError(e, "Cannot store UserLogin information: " + e.getMessage(), MODULE);
                return false;
            }
        }
        return true;
    }

    /**
     * Gets the userLogin from the userLoginId in the result of the JWT validation
     * If it fails, log a warning or error message
     * @param delegator The current delegator
     * @param jwtMap Map of name, value pairs composing the result of the JWT validation
     * @return userLogin The userLogin GenericValue extracted from DB
     */
    private static GenericValue getUserlogin(Delegator delegator, Map<String, Object> jwtMap) {
        String userLoginId = getUserLoginId(jwtMap);

        if (UtilValidate.isEmpty(userLoginId)) {
            Debug.logWarning("No userLoginId found in the JWT token.", MODULE);
            return null;
        }

        GenericValue userLogin = null;
        try {
            userLogin = EntityQuery.use(delegator).from("UserLogin").where("userLoginId", userLoginId).queryOne();
            if (userLogin == null) {
                Debug.logWarning("There was a problem with the JWT token. Could not find provided userLogin " + userLoginId, MODULE);
            }
        } catch (GenericEntityException e) {
            Debug.logError(e, "Cannot get UserLogin information: " + e.getMessage(), MODULE);
        }
        return userLogin;
    }

    /**
     * Gets the mapped user identity from validated claims. External issuer claims are normalized to userLoginId;
     * OFBiz-issued tokens prefer sub and fall back to the legacy userLoginId claim.
     * @param claims the claims returned by token validation
     * @return the user login ID, or null if neither claim contains a non-empty string
     */
    public static String getUserLoginId(Map<String, ?> claims) {
        if (claims == null) {
            return null;
        }
        Object legacyValue = claims.get("userLoginId");
        if (!OFBIZ_ISSUER.equals(claims.get("iss"))) {
            return legacyValue instanceof String ? (String) legacyValue : null;
        }
        Object subjectValue = claims.get("sub");
        String userLoginId = legacyValue instanceof String ? (String) legacyValue : null;
        String subject = subjectValue instanceof String ? (String) subjectValue : null;
        if (hasConflictingUserLoginIdClaims(userLoginId, subject)) {
            return null;
        }
        return UtilValidate.isNotEmpty(subject) ? subject : userLoginId;
    }

    /**
     * Selects an identity only to derive the per-user key before validating a decoded cookie token.
     * Conflict detection and logging must happen after signature verification in {@link #validateToken(String, String)}.
     * @param userLoginId the legacy private claim
     * @param subject the standard subject claim
     * @return the preferred identity candidate
     */
    public static String getUserLoginIdFromUnverifiedClaims(String userLoginId, String subject) {
        return UtilValidate.isNotEmpty(subject) ? subject : userLoginId;
    }

    private static boolean hasValidRegisteredClaimTypes(Map<String, ?> claims) {
        for (String claim : new String[] {"iss", "sub", "jti"}) {
            if (claims.containsKey(claim) && !(claims.get(claim) instanceof String)) {
                return false;
            }
        }
        Object audience = claims.get("aud");
        if (claims.containsKey("aud") && !(audience instanceof String)
                && (!(audience instanceof List<?>) || ((List<?>) audience).stream().anyMatch(value -> !(value instanceof String)))) {
            return false;
        }
        for (String claim : new String[] {"exp", "nbf", "iat"}) {
            if (claims.containsKey(claim) && !(claims.get(claim) instanceof Number)) {
                return false;
            }
        }
        return true;
    }

    private static boolean hasConflictingUserLoginIdClaims(Map<String, ?> claims) {
        Object legacyValue = claims.get("userLoginId");
        Object subjectValue = claims.get("sub");
        return hasConflictingUserLoginIdClaims(
                legacyValue instanceof String ? (String) legacyValue : null,
                subjectValue instanceof String ? (String) subjectValue : null);
    }

    private static boolean hasConflictingUserLoginIdClaims(String userLoginId, String subject) {
        if (userLoginId != null && subject != null && !userLoginId.equals(subject)) {
            Debug.logFatal("JWT contains different values for subject and userLoginId claims.", MODULE);
            return true;
        }
        return false;
    }

    private static void addClaim(JWTCreator.Builder builder, String name, Object value) {
        if (value == null) {
            builder.withNullClaim(name);
        } else if (value instanceof Boolean) {
            builder.withClaim(name, (Boolean) value);
        } else if (value instanceof Integer) {
            builder.withClaim(name, (Integer) value);
        } else if (value instanceof Long) {
            builder.withClaim(name, (Long) value);
        } else if (value instanceof Double) {
            builder.withClaim(name, (Double) value);
        } else if (value instanceof String) {
            builder.withClaim(name, (String) value);
        } else if (value instanceof Date) {
            builder.withClaim(name, (Date) value);
        } else if (value instanceof Instant) {
            builder.withClaim(name, (Instant) value);
        } else if (value instanceof List<?>) {
            builder.withClaim(name, (List<?>) value);
        } else if (value instanceof Map<?, ?>) {
            Map<String, Object> mapValue = new HashMap<>();
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                if (!(entry.getKey() instanceof String)) {
                    throw new IllegalArgumentException("JWT claim maps must have String keys.");
                }
                mapValue.put((String) entry.getKey(), entry.getValue());
            }
            builder.withClaim(name, mapValue);
        } else {
            throw new IllegalArgumentException("Unsupported JWT claim value type: " + value.getClass().getName());
        }
    }

    /**
     * Validate the token usingJWTManager::validateToken
     * If it fails, returns a ModelService.ERROR_MESSAGE in the result
     * @param jwtToken The JWT which normally contains the userLoginId
     * @param key the secret key to decrypt the token
     * @return Map of name, value pairs composing the result
     */
    private static Map<String, Object> validateJwtToken(String jwtToken, Delegator delegator) {
        Map<String, Object> result = validateToken(delegator, jwtToken);
        if (result.containsKey(ModelService.ERROR_MESSAGE)) {
            // Something unexpected happened here
            Debug.logWarning("There was a problem with the JWT token, no single sign on user login possible.", MODULE);
        }
        return result;
    }
}
