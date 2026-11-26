package org.keycloak.authenticator.higherlevel;

import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class HigherLevelMapperTest {
    @Test
    void mapsEverySupportedFactorCombination() {
        assertEquals(1, HigherLevelMapper.strengthFromAmr(Set.of("pwd")));
        assertEquals(2, HigherLevelMapper.strengthFromAmr(Set.of("pwd", "sq")));
        assertEquals(3, HigherLevelMapper.strengthFromAmr(Set.of("pwd", "otp")));
        assertEquals(4, HigherLevelMapper.strengthFromAmr(Set.of("pwd", "sq", "otp")));
        assertEquals(5, HigherLevelMapper.strengthFromAmr(Set.of("pwd", "device")));
        assertEquals(6, HigherLevelMapper.strengthFromAmr(Set.of("pwd", "sq", "device")));
        assertEquals(7, HigherLevelMapper.strengthFromAmr(Set.of("pwd", "otp", "device")));
        assertEquals(8, HigherLevelMapper.strengthFromAmr(Set.of("pwd", "sq", "otp", "device")));
    }

    @Test
    void doesNotGrantStrengthWithoutPassword() {
        assertNull(HigherLevelMapper.strengthFromAmr(Set.of("sq", "otp", "device")));
    }

    @Test
    void ignoresOtherAmrValues() {
        assertEquals(3, HigherLevelMapper.strengthFromAmr(Set.of("pwd", "otp", "other")));
    }
}
