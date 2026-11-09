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
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.ofbiz.webapp.control;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Date;
import java.util.List;
import java.util.Map;

import com.auth0.jwk.Jwk;
import com.auth0.jwk.JwkProvider;
import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import org.apache.ofbiz.entity.Delegator;
import org.apache.ofbiz.service.ModelService;
import org.junit.Test;

public class JWTManagerTests {
    private final Delegator delegator = mock(Delegator.class);

    @Test
    public void testCreateAndValidateTypedClaims() {
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> claims = Map.of(
                "sub", "alice",
                "aud", List.of("ofbiz-api", "reports"),
                "nbf", now - 1,
                "jti", "token-id",
                "active", true,
                "details", Map.of("role", "admin"));

        String token = JWTManager.createJwt(delegator, claims, 60);
        Map<String, Object> validatedClaims = JWTManager.validateToken(token, JWTManager.getJWTKey(delegator));

        assertFalse(validatedClaims.containsKey(ModelService.ERROR_MESSAGE));
        assertEquals("alice", JWTManager.getUserLoginId(validatedClaims));
        assertEquals(List.of("ofbiz-api", "reports"), validatedClaims.get("aud"));
        assertEquals(now - 1, ((Number) validatedClaims.get("nbf")).longValue());
        assertEquals("token-id", validatedClaims.get("jti"));
        assertEquals(Boolean.TRUE, validatedClaims.get("active"));
        assertEquals("admin", ((Map<?, ?>) validatedClaims.get("details")).get("role"));
        assertTrue(validatedClaims.get("exp") instanceof Number);
        assertTrue(validatedClaims.get("iat") instanceof Number);
    }

    @Test
    public void testLegacyAndSubjectIdentityClaimsAreAliases() {
        assertEquals("legacy-user", JWTManager.getUserLoginId(Map.of("iss", "ApacheOFBiz", "userLoginId", "legacy-user")));
        assertEquals("subject-user", JWTManager.getUserLoginId(Map.of("iss", "ApacheOFBiz", "sub", "subject-user")));
        assertEquals("same-user", JWTManager.getUserLoginId(
                Map.of("iss", "ApacheOFBiz", "userLoginId", "same-user", "sub", "same-user")));
    }

    @Test
    public void testConflictingIdentityClaimsAreRejected() {
        String token = JWT.create()
                .withIssuer("ApacheOFBiz")
                .withSubject("different-user")
                .withClaim("userLoginId", "legacy-user")
                .withIssuedAt(new java.util.Date())
                .withExpiresAt(new java.util.Date(System.currentTimeMillis() + 60_000))
                .sign(Algorithm.HMAC512(JWTManager.getJWTKey(delegator)));

        Map<String, Object> claims = JWTManager.validateToken(token, JWTManager.getJWTKey(delegator));

        assertTrue(claims.containsKey(ModelService.ERROR_MESSAGE));
        assertNull(JWTManager.getUserLoginId(
                Map.of("iss", "ApacheOFBiz", "userLoginId", "legacy-user", "sub", "different-user")));
    }

    @Test
    public void testUnknownIssuerIsRejected() {
        String token = JWT.create()
                .withIssuer("UnknownIssuer")
                .sign(Algorithm.HMAC512(JWTManager.getJWTKey(delegator)));

        assertTrue(JWTManager.validateToken(delegator, token)
                .containsKey(ModelService.ERROR_MESSAGE));
    }

    @Test
    public void testUnexpectedAlgorithmIsRejected() {
        String token = JWT.create()
                .withIssuer("https://issuer.example.test")
                .withKeyId("external-key")
                .sign(Algorithm.HMAC256(JWTManager.getJWTKey(delegator)));

        assertTrue(JWTManager.validateToken(delegator, token)
                .containsKey(ModelService.ERROR_MESSAGE));
    }

    @Test
    public void testOfbizTokenStillValidWhenExternalIssuerIsConfigured() {
        String token = JWTManager.createJwt(delegator, Map.of("userLoginId", "legacy-user"), 60);

        Map<String, Object> claims = JWTManager.validateToken(delegator, token);

        assertFalse(claims.containsKey(ModelService.ERROR_MESSAGE));
        assertEquals("ApacheOFBiz", claims.get("iss"));
        assertEquals("legacy-user", claims.get("sub"));
        assertEquals("legacy-user", JWTManager.getUserLoginId(claims));
    }

    @Test
    public void testExternalMappedIdentityIsNotReplacedByOpaqueSubject() throws Exception {
        KeyPair keyPair = generateRsaKeyPair();
        JwkProvider jwkProvider = jwkProviderFor((RSAPublicKey) keyPair.getPublic());
        String token = createExternalToken(keyPair, Map.of("userLoginId", "mapped-user"));
        JWTManager.TrustedIssuer issuer = trustedIssuer("userLoginId");

        Map<String, Object> claims = JWTManager.validateExternalToken(token, JWT.decode(token), issuer, jwkProvider);

        assertFalse(claims.containsKey(ModelService.ERROR_MESSAGE));
        assertEquals("opaque-subject", claims.get("sub"));
        assertEquals("mapped-user", JWTManager.getUserLoginId(claims));
    }

    @Test
    public void testExternalSubjectIsDefaultIdentityClaim() throws Exception {
        KeyPair keyPair = generateRsaKeyPair();
        JwkProvider jwkProvider = jwkProviderFor((RSAPublicKey) keyPair.getPublic());
        String token = createExternalToken(keyPair, Map.of());
        JWTManager.TrustedIssuer issuer = trustedIssuer("sub");

        Map<String, Object> claims = JWTManager.validateExternalToken(token, JWT.decode(token), issuer, jwkProvider);

        assertFalse(claims.containsKey(ModelService.ERROR_MESSAGE));
        assertEquals("opaque-subject", JWTManager.getUserLoginId(claims));
    }

    @Test
    public void testExternalAudienceIsRequired() throws Exception {
        KeyPair keyPair = generateRsaKeyPair();
        JwkProvider jwkProvider = jwkProviderFor((RSAPublicKey) keyPair.getPublic());
        String token = createExternalToken(keyPair, Map.of(), false);
        JWTManager.TrustedIssuer issuer = trustedIssuer("sub");

        assertTrue(JWTManager.validateExternalToken(token, JWT.decode(token), issuer, jwkProvider)
                .containsKey(ModelService.ERROR_MESSAGE));
    }

    private static JWTManager.TrustedIssuer trustedIssuer(String userClaim) {
        return new JWTManager.TrustedIssuer("https://issuer.example.test", "ofbiz-test",
                List.of("RS256"), userClaim, "https://issuer.example.test/jwks");
    }

    private static JwkProvider jwkProviderFor(RSAPublicKey publicKey) throws Exception {
        Jwk jwk = mock(Jwk.class);
        when(jwk.getPublicKey()).thenReturn(publicKey);
        return keyId -> {
            assertEquals("key-id", keyId);
            return jwk;
        };
    }

    private static String createExternalToken(KeyPair keyPair, Map<String, String> additionalClaims) {
        return createExternalToken(keyPair, additionalClaims, true);
    }

    private static String createExternalToken(KeyPair keyPair, Map<String, String> additionalClaims, boolean includeAudience) {
        com.auth0.jwt.JWTCreator.Builder builder = JWT.create()
                .withIssuer("https://issuer.example.test")
                .withKeyId("key-id")
                .withSubject("opaque-subject")
                .withIssuedAt(new Date())
                .withExpiresAt(new Date(System.currentTimeMillis() + 60_000));
        if (includeAudience) {
            builder.withAudience("ofbiz-test");
        }
        additionalClaims.forEach(builder::withClaim);
        return builder.sign(Algorithm.RSA256(null, (RSAPrivateKey) keyPair.getPrivate()));
    }

    private static KeyPair generateRsaKeyPair() {
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
            keyPairGenerator.initialize(2048);
            return keyPairGenerator.generateKeyPair();
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
