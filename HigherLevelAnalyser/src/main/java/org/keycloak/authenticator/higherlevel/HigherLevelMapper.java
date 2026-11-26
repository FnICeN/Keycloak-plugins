package org.keycloak.authenticator.higherlevel;

import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAccessTokenMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAttributeMapperHelper;
import org.keycloak.protocol.oidc.mappers.OIDCIDTokenMapper;
import org.keycloak.protocol.oidc.mappers.UserInfoTokenMapper;
import org.keycloak.authentication.authenticators.util.AuthenticatorUtils;
import org.keycloak.protocol.oidc.utils.AmrUtils;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.IDToken;
import org.jboss.logging.Logger;

import java.util.*;

public class HigherLevelMapper extends AbstractOIDCProtocolMapper implements OIDCAccessTokenMapper, OIDCIDTokenMapper, UserInfoTokenMapper {
    public static final String PROVIDER_ID = "final-level-mapper";
    private static final String AUTH_LEVEL_ATTRIBUTE = "authLevel";
    private static final Logger logger = Logger.getLogger(HigherLevelMapper.class);

    private static final List<ProviderConfigProperty> configProperties = new ArrayList<>();

    static {
        OIDCAttributeMapperHelper.addTokenClaimNameConfig(configProperties);
        OIDCAttributeMapperHelper.addIncludeInTokensConfig(configProperties, HigherLevelMapper.class);
    }

    @Override
    public String getDisplayType() {
        return "Final Level Mapper";
    }

    @Override
    public String getDisplayCategory() {
        return "Token Mapper";
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return configProperties;
    }

    @Override
    public String getHelpText() {
        return "Calculates authentication strength from completed AMR factors, limits it by user authLevel, and adds the final level to the token";
    }

    @Override
    protected void setClaim(IDToken token, ProtocolMapperModel mappingModel, UserSessionModel userSession, KeycloakSession keycloakSession, ClientSessionContext clientSessionCtx) {
        Map<String, Integer> executions = AuthenticatorUtils.parseCompletedExecutions(
                userSession.getNote(org.keycloak.models.Constants.AUTHENTICATORS_COMPLETED));
        Set<String> amr = new HashSet<>(AmrUtils.getAuthenticationExecutionReferences(executions, userSession.getRealm()));
        Integer strength = strengthFromAmr(amr);
        if (strength == null) {
            logger.warnf("No valid pwd AMR for user session %s (amr=%s); authentication strength omitted",
                    userSession.getId(), amr);
            clientSessionCtx.getClientSession().setNote(org.keycloak.models.Constants.LEVEL_OF_AUTHENTICATION, "0");
            token.setAcr("0");
            return;
        }

        String rawAuthLevel = userSession.getUser().getFirstAttribute(AUTH_LEVEL_ATTRIBUTE);
        Integer authLevel = parseAuthLevel(rawAuthLevel);
        int finalLevel = authLevel == null ? strength : Math.min(authLevel, strength);

        // ACR Mapper reads this note from the authenticated client session, not an authentication-session auth note.
        clientSessionCtx.getClientSession().setNote(org.keycloak.models.Constants.LEVEL_OF_AUTHENTICATION, String.valueOf(strength));
        token.setAcr(String.valueOf(strength));
        OIDCAttributeMapperHelper.mapClaim(token, mappingModel, String.valueOf(finalLevel));
        logger.infof("Authentication strength: userSession=%s, amr=%s, strength=%d, authLevel=%s, finalLevel=%d",
                userSession.getId(), amr, strength, authLevel, finalLevel);
    }

    static Integer strengthFromAmr(Set<String> amr) {
        if (!amr.contains("pwd")) {
            return null;
        }
        return 1 + (amr.contains("sq") ? 1 : 0)
                + (amr.contains("otp") ? 2 : 0)
                + (amr.contains("device") ? 4 : 0);
    }

    private static Integer parseAuthLevel(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return Integer.valueOf(value);
        } catch (NumberFormatException e) {
            logger.warnf("Invalid authLevel '%s'; using AMR strength", value);
            return null;
        }
    }
}
