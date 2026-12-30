package com.lightwell.cxf.hello;

import java.util.List;

import org.apache.cxf.rs.security.oauth2.common.Client;
import org.apache.cxf.rs.security.oauth2.grants.code.AuthorizationCodeRegistration;
import org.apache.cxf.rs.security.oauth2.grants.code.ServerAuthorizationCodeGrant;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class AuthorizationCodeSingleUseTest {

    /** An authorization code must not be accepted more than once (RFC 6749 §4.1.2). */
    @Test
    void authorizationCodeIsInvalidAfterFirstRedemption() throws Exception {
        Client client = new Client("test-client", "test-secret", true);
        client.setAllowedGrantTypes(List.of("authorization_code"));

        AuditedCodeDataProvider provider = new AuditedCodeDataProvider();
        provider.setClients(List.of(client));
        provider.init();

        AuthorizationCodeRegistration reg = new AuthorizationCodeRegistration();
        reg.setClient(client);

        ServerAuthorizationCodeGrant grant = provider.createCodeGrant(reg);
        String code = grant.getCode();

        provider.removeCodeGrant(code);
        ServerAuthorizationCodeGrant second = provider.removeCodeGrant(code);

        assertThat(second).isNull();
    }
}
