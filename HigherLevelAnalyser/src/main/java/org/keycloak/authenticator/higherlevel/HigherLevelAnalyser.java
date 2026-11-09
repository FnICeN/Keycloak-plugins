package org.keycloak.authenticator.higherlevel;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.jboss.logging.Logger;

public class HigherLevelAnalyser implements Authenticator {

    private static final Logger logger = Logger.getLogger(HigherLevelAnalyser.class);

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        UserModel user = context.getUser();

        if (user == null) {
            logger.warn("No user found in authentication context");
            context.success();
            return;
        }

        String authLevelStr = user.getFirstAttribute(Constants.AUTH_LEVEL_ATTRIBUTE);
        Integer authLevel = parseIntOrNull(authLevelStr);

        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        String loaStr = authSession.getAuthNote(Constants.LEVEL_OF_AUTHENTICATION);
        Integer loa = parseIntOrNull(loaStr);

        Integer finalLevel;
        if (authLevel != null && loa != null) {
            finalLevel = Math.min(authLevel, loa);
        } else if (authLevel != null || loa != null) {
            finalLevel = authLevel != null ? authLevel : loa;
        } else finalLevel = null;

        // 存储到UserSession中
        if (finalLevel != null) {
            authSession.setUserSessionNote(Constants.FINAL_AUTH_LEVEL, String.valueOf(finalLevel));
        } else {
            throw new NumberFormatException("final level analyse failed");
        }

        logger.infof("User %s: authLevel=%d, LoA=%d, finalLevel=%d",
                user.getUsername(), authLevel, loa, finalLevel);

        context.success();
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        context.success();
    }

    @Override
    public boolean requiresUser() {
        return true;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
    }

    @Override
    public void close() {
    }

    private Integer parseIntOrNull(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
