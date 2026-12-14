(function (g) {
    'use strict';

    const { toHex } = g.LPP.crypto;

    const LORAWAN_V1 = 0x00;

    const MHDRMask = {
        TYPE: 0xE0,
        RFU: 0x1C,
        MAJOR: 0x03,
    };

    const DLSettingsMask = {
        RX2_DR: 0x0F,
        RX1_DR_OFFSET: 0x70,
        OPT_NEG: 0x80,
    };

    const MType = {
        JOIN_REQUEST: 0x00,
        JOIN_ACCEPT: 0x20,
        UNCONFIRMED_UP: 0x40,
        UNCONFIRMED_DOWN: 0x60,
        CONFIRMED_UP: 0x80,
        CONFIRMED_DOWN: 0xA0,
        REJOIN_REQUEST: 0xC0,
        PROPRIETARY: 0xE0,
    };

    const Version = {
        V10: '1.0.4',
        V11: '1.1',
    };

    const JoinType = {
        JOIN_REQ: 0xFF,
        REJOIN_TYPE_0: 0x00,
        REJOIN_TYPE_1: 0x01,
        REJOIN_TYPE_2: 0x02,
    };

    const Direction = {
        UP: 0x00,
        DOWN: 0x01,
    };

    const FCtrlUp = {
        ADR: 0x80,
        ADRACKREQ: 0x40,
        ACK: 0x20,
        CLASS_B: 0x10,
    };

    const FCtrlDown = {
        ADR: 0x80,
        ACK: 0x20,
        FPENDING: 0x10,
    };

    function toHexStr(value) {
        return toHex(value);
    }

    function toBeHexStr(value) {
        return toHex(value.slice().reverse());
    }

    g.LPP = g.LPP || {};
    g.LPP.constants = {
        LORAWAN_V1, MHDRMask, DLSettingsMask, MType, Version, JoinType, Direction,
        FCtrlUp, FCtrlDown, toHexStr, toBeHexStr,
    };
})(globalThis);
