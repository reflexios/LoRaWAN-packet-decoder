(function (g) {
    'use strict';

    const {
        MHDRMask, LORAWAN_V1, MType, JoinType, Direction, Version, DLSettingsMask,
        FCtrlUp, FCtrlDown, toHexStr, toBeHexStr,
    } = g.LPP.constants;
    const { cmac, xor, getJsIntKey, getJsEncKey, decryptFOpts, aesEcb, concatBytes } = g.LPP.crypto;

    function bytesEqual(a, b) {
        if (a.length !== b.length) return false;
        for (let i = 0; i < a.length; i++) {
            if (a[i] !== b[i]) return false;
        }
        return true;
    }

    function bytesToIntLE(bytes) {
        let value = 0;
        for (let i = bytes.length - 1; i >= 0; i--) {
            value = (value << 8) | bytes[i];
        }
        return value;
    }

    class Keys {
        constructor({
            nwkkey = null, nwkskey = null, snwksintkey = null, fnwksintkey = null,
            nwksenckey = null, appkey = null, appskey = null,
        } = {}) {
            this.nwkkey = nwkkey;
            this.nwkskey = nwkskey;
            this.snwksintkey = snwksintkey;
            this.fnwksintkey = fnwksintkey;
            this.nwksenckey = nwksenckey;
            this.appkey = appkey;
            this.appskey = appskey;
        }

        getKey(name) {
            const key = this[name.toLowerCase()];
            if (key === null || key === undefined) {
                throw new Error(`${name} must be set!`);
            }
            return key;
        }
    }

    class DeviceContext {
        constructor({
            fcnt_up, version, fcnt_down = null, n_fcnt_down = null, a_fcnt_down = null,
            tx_dr = null, tx_ch = null, legacy_fopts = false,
        } = {}) {
            this.fcnt_up = fcnt_up;
            this.version = version;
            this.fcnt_down = fcnt_down;
            this.n_fcnt_down = n_fcnt_down;
            this.a_fcnt_down = a_fcnt_down;
            this.tx_dr = tx_dr;
            this.tx_ch = tx_ch;
            this.legacy_fopts = legacy_fopts;
        }
    }

    class MHDRParser {
        static DIRECTION = {
            [MType.JOIN_REQUEST]: Direction.UP,
            [MType.JOIN_ACCEPT]: Direction.DOWN,
            [MType.UNCONFIRMED_UP]: Direction.UP,
            [MType.UNCONFIRMED_DOWN]: Direction.DOWN,
            [MType.CONFIRMED_UP]: Direction.UP,
            [MType.CONFIRMED_DOWN]: Direction.DOWN,
            [MType.REJOIN_REQUEST]: Direction.UP,
            [MType.PROPRIETARY]: Direction.UP,
        };

        static DIRECTION_NAMES = { [Direction.UP]: 'UP', [Direction.DOWN]: 'DOWN' };

        static MTYPE_NAMES = {
            [MType.JOIN_REQUEST]: 'JOIN_REQ',
            [MType.JOIN_ACCEPT]: 'JOIN_ACC',
            [MType.UNCONFIRMED_UP]: 'UNCONF_UP',
            [MType.UNCONFIRMED_DOWN]: 'UNCONF_DOWN',
            [MType.CONFIRMED_UP]: 'CONF_UP',
            [MType.CONFIRMED_DOWN]: 'CONF_DOWN',
            [MType.REJOIN_REQUEST]: 'REJOIN_REQ',
            [MType.PROPRIETARY]: 'PROPR',
        };

        constructor(mhdr) {
            const majorVersion = mhdr & MHDRMask.MAJOR;
            if (majorVersion !== LORAWAN_V1) {
                throw new Error(`Invalid major version: ${majorVersion}!`);
            }

            const rfuBits = mhdr & MHDRMask.RFU;
            if (rfuBits !== 0x00) {
                throw new Error('Invalid LoRaWAN packet!');
            }

            this.mtype = mhdr & MHDRMask.TYPE;
            this.raw = mhdr;
        }

        get raw() { return this._raw; }
        set raw(value) { this._raw = value; }
        get mtype() { return this._mtype; }
        set mtype(value) { this._mtype = value; }

        getMtype() { return this.mtype; }
        getMtypeName() { return MHDRParser.MTYPE_NAMES[this.mtype]; }
        getDirection() { return MHDRParser.DIRECTION[this.mtype]; }
        get directionName() { return MHDRParser.DIRECTION_NAMES[this.getDirection()]; }
    }

    class JoinRequestParser {
        constructor(parser, packet) {
            this.parser = parser;
            if (packet.length !== 23) {
                throw new Error('Invalid LoRaWAN packet!');
            }

            packet = packet.subarray(1);
            this.raw = packet.subarray(0, packet.length - 4);
            this.mic = packet.subarray(packet.length - 4);
            this.joinEui = packet.subarray(0, 8);
            this.devEui = packet.subarray(8, 16);
            this.devNonce = packet.subarray(16, 18);
        }

        getRaw() { return this.raw; }
        getMic() { return this.mic; }

        verifyMic() {
            const parser = this.parser;

            const version = parser.getVersion();
            const keyName = version === Version.V11 ? 'NwkKey' : 'AppKey';
            const key = parser.getKeys().getKey(keyName);

            const message = concatBytes(
                new Uint8Array([parser.getMhdr().raw]), this.getRaw());

            const verifyCode = cmac(key, message);
            return bytesEqual(verifyCode.subarray(0, 4), this.getMic());
        }

        parse() {
            return {
                'JoinEUI': toHexStr(this.joinEui),
                'JoinEUI(BE)': toBeHexStr(this.joinEui),
                'DevEUI': toHexStr(this.devEui),
                'DevEUI(BE)': toBeHexStr(this.devEui),
                'DevNonce': toHexStr(this.devNonce),
            };
        }

        getJoinType() { return JoinType.JOIN_REQ; }
        getDevEui() { return this.devEui; }
        getDevNonce() { return this.devNonce; }
        getJoinEui() { return this.joinEui; }
    }

    class ReJoinRequestParser {
        constructor(parser, packet, joinEui = null) {
            this.parser = parser;
            if (joinEui) {
                this.setJoinEui(joinEui);
            }
            this.rejoinType = packet[1];

            this.raw = packet.subarray(1, packet.length - 4);
            this.mic = packet.subarray(packet.length - 4);

            switch (this.rejoinType) {
                case JoinType.REJOIN_TYPE_0:
                case JoinType.REJOIN_TYPE_2:
                    if (packet.length !== 19) {
                        throw new Error('Invalid LoRaWAN packet!');
                    }

                    this.devEui = packet.subarray(5, 13);
                    this.netId = packet.subarray(2, 5);
                    this.rjCount = packet.subarray(13, 15);
                    break;

                case JoinType.REJOIN_TYPE_1:
                    if (packet.length !== 24) {
                        throw new Error('Invalid LoRaWAN packet!');
                    }

                    this.joinEui = packet.subarray(2, 10);
                    this.devEui = packet.subarray(10, 18);
                    this.rjCount = packet.subarray(18, 20);
                    break;

                default:
                    throw new Error(`${this.rejoinType} is not a valid JoinType`);
            }
        }

        getRaw() { return this.raw; }
        getMic() { return this.mic; }

        verifyMic() {
            const parser = this.parser;
            const keys = parser.getKeys();

            const message = concatBytes(
                new Uint8Array([parser.getMhdr().raw]), this.getRaw());

            let key;
            if (this.rejoinType === JoinType.REJOIN_TYPE_1) {
                const nwkkey = keys.getKey('NwkKey');
                key = getJsIntKey(nwkkey, this.devEui);
            } else {
                key = keys.getKey('SNwkSIntKey');
            }

            const verifyCode = cmac(key, message);
            return bytesEqual(verifyCode.subarray(0, 4), this.getMic());
        }

        parse() {
            if (this.rejoinType === JoinType.REJOIN_TYPE_1) {
                return {
                    'ReJoinType': this.rejoinType,
                    'JoinEUI': toHexStr(this.joinEui),
                    'JoinEUI(BE)': toBeHexStr(this.joinEui),
                    'DevEUI': toHexStr(this.devEui),
                    'DevEUI(BE)': toBeHexStr(this.devEui),
                    'RjCount': toHexStr(this.rjCount),
                };
            }

            return {
                'ReJoinType': this.rejoinType,
                'NetID': toHexStr(this.netId),
                'NetID(int)': bytesToIntLE(this.netId),
                'DevEUI': toHexStr(this.devEui),
                'DevEUI(BE)': toBeHexStr(this.devEui),
                'RjCount': toHexStr(this.rjCount),
            };
        }

        getJoinType() { return this.rejoinType; }
        getDevEui() { return this.devEui; }
        getDevNonce() { return this.rjCount; }

        setJoinEui(joinEui) {
            if (joinEui.length !== 8) {
                throw new Error('Invalid join_eui value!');
            }
            this.joinEui = joinEui;
        }

        getJoinEui() {
            if (this.joinEui) {
                return this.joinEui;
            }
            return new Uint8Array(8);
        }
    }

    class JoinAcceptParser {
        constructor(parser, packet, joinRequest) {
            this.parser = parser;
            this.joinReq = joinRequest;
            if (packet.length !== 17 && packet.length !== 33) {
                throw new Error('Invalid LoRaWAN packet!');
            }

            packet = packet.subarray(1);
            packet = this.decryptPayload(packet);
            this.raw = packet.subarray(0, packet.length - 4);
            this.joinNonce = packet.subarray(0, 3);
            this.netId = packet.subarray(3, 6);
            this.devAddr = packet.subarray(6, 10);
            this.dlSettings = packet[10];
            this.rxDelay = packet[11];
            this.cfList = null;
            if (packet.length > 16) {
                this.cfList = packet.subarray(12, packet.length - 4);
            }
            this.mic = packet.subarray(packet.length - 4);
        }

        decryptPayload(payload) {
            const parser = this.parser;
            const version = parser.getVersion();
            const keys = parser.getKeys();

            let key;
            if (version === Version.V11) {
                const devEui = this.joinReq.getDevEui();
                const reqType = this.joinReq.getJoinType();
                key = keys.getKey('NwkKey');
                if (reqType !== JoinType.JOIN_REQ) {
                    key = getJsEncKey(key, devEui);
                }
            } else {
                key = keys.getKey('AppKey');
            }

            return aesEcb(key, payload);
        }

        getRaw() { return this.raw; }
        getMic() { return this.mic; }

        verifyMic() {
            const parser = this.parser;
            const version = parser.getVersion();
            const keys = parser.getKeys();

            let message;
            let key;
            if (this.optNeg) {
                const devEui = this.joinReq.getDevEui();
                const reqType = this.joinReq.getJoinType();
                const nwkkey = keys.getKey('NwkKey');
                key = getJsIntKey(nwkkey, devEui);

                message = concatBytes(
                    new Uint8Array([reqType]),
                    this.joinReq.getJoinEui(),
                    this.joinReq.getDevNonce(),
                    new Uint8Array([parser.getMhdr().raw]),
                    this.raw,
                );
            } else {
                const keyName = version === Version.V11 ? 'NwkKey' : 'AppKey';
                key = keys.getKey(keyName);

                message = concatBytes(
                    new Uint8Array([parser.getMhdr().raw]), this.raw);
            }

            const verifyCode = cmac(key, message);
            return bytesEqual(verifyCode.subarray(0, 4), this.getMic());
        }

        get optNeg() {
            return Boolean(this.dlSettings & DLSettingsMask.OPT_NEG);
        }

        getDlSettings() {
            return {
                'Raw': this.dlSettings,
                'OptNeg': this.optNeg,
                'RX2 DataRate': this.dlSettings & DLSettingsMask.RX2_DR,
                'RX1 DataRate Offset': this.dlSettings & DLSettingsMask.RX1_DR_OFFSET,
            };
        }

        parse() {
            return {
                'JoinNonce': toHexStr(this.joinNonce),
                'NetID': toHexStr(this.netId),
                'NetID(int)': bytesToIntLE(this.netId),
                'DevAddr': toHexStr(this.devAddr),
                'DevAddr(BE)': toBeHexStr(this.devAddr),
                'DLSettings': this.getDlSettings(),
                'RxDelay': this.rxDelay,
                'CFList': this.cfList !== null ? toHexStr(this.cfList) : null,
            };
        }
    }

    class MACPayloadParser {
        constructor(parser, packet) {
            this.parser = parser;

            if (parser.devCtx === null || parser.devCtx === undefined) {
                throw new Error('dev_ctx must be set for MACPayload!');
            }

            this.fopts = null;
            this.frmPayload = null;
            this.fport = null;

            this.mic = packet.subarray(packet.length - 4);
            this.encryptedRaw = packet = packet.subarray(1, packet.length - 4);
            this.devaddr = packet.subarray(0, 4);
            this.fctrl = packet[4];
            this.fcnt = packet.subarray(5, 7);

            if (this.foptsLen > 0) {
                this.fopts = packet.subarray(7, 7 + this.foptsLen);
            }

            packet = packet.subarray(7 + this.foptsLen);
            if (packet.length > 0) {
                this.fport = packet[0];
                if (packet.length > 1) {
                    this.frmPayload = packet.subarray(1);
                }
            }

            this.decryptFopts();
            this.decryptPayload();
        }

        get foptsLen() {
            return this.fctrl & 0x0F;
        }

        get fcntIntPacket() {
            return bytesToIntLE(this.fcnt);
        }

        get fcntInt() {
            const parser = this.parser;
            const devCtx = parser.devCtx;
            const direction = parser.getMhdr().getDirection();

            if (direction === Direction.UP) {
                return devCtx.fcnt_up;
            }

            if (parser.getVersion() === Version.V10) {
                return devCtx.fcnt_down !== null ? devCtx.fcnt_down : this.fcntIntPacket;
            }

            if (devCtx.legacy_fopts || !this.fport) {
                return devCtx.n_fcnt_down;
            }

            return devCtx.a_fcnt_down;
        }

        decryptPayload() {
            if (this.frmPayload === null) {
                return;
            }

            const parser = this.parser;
            const keys = parser.getKeys();
            const version = parser.getVersion();
            const fport = this.fport;

            let keyName = version === Version.V11 ? 'NwkSEncKey' : 'NwkSKey';
            if (fport !== null && fport > 0) {
                keyName = 'AppSKey';
            }
            const key = keys.getKey(keyName);

            const devAddr = this.devaddr;
            const fcnt = this.fcntInt;
            const direction = parser.getMhdr().getDirection();

            const blockA = new Uint8Array([
                0x01,
                0x00,
                0x00,
                0x00,
                0x00,
                direction,
                devAddr[0],
                devAddr[1],
                devAddr[2],
                devAddr[3],
                fcnt & 0xFF,
                (fcnt >> 8) & 0xFF,
                (fcnt >> 16) & 0xFF,
                (fcnt >> 24) & 0xFF,
                0x00,
                0x00,
            ]);

            const pld = this.frmPayload;
            const pldSize = pld.length;
            const pldEnc = [];

            for (let i = 0; i < Math.floor(pldSize / 16) + 1; i++) {
                const blockCount = i + 1;
                blockA[15] = blockCount & 0xFF;
                const blockS = aesEcb(key, blockA);
                const blockPld = pld.subarray(i * 16, blockCount * 16);
                pldEnc.push(xor(blockPld, blockS));
            }

            this.frmPayload = concatBytes(...pldEnc);
        }

        decryptFopts() {
            if (this.fopts === null) {
                return;
            }

            const parser = this.parser;
            const version = parser.getVersion();

            if (version === Version.V10) {
                return;
            }

            const keys = parser.getKeys();
            const nwksenckey = keys.getKey('NwkSEncKey');
            this.fopts = decryptFOpts(
                nwksenckey,
                parser.getMhdr().getDirection(),
                this.devaddr,
                this.fcntInt,
                this.fopts,
                parser.devCtx.legacy_fopts,
                this.fport,
            );
        }

        getFctrl() {
            const direction = this.parser.getMhdr().getDirection();

            if (direction === Direction.UP) {
                return {
                    'ADR': Boolean(this.fctrl & FCtrlUp.ADR),
                    'ADRACKREQ': Boolean(this.fctrl & FCtrlUp.ADRACKREQ),
                    'ACK': Boolean(this.fctrl & FCtrlUp.ACK),
                    'CLASS B': Boolean(this.fctrl & FCtrlUp.CLASS_B),
                    'FOpts length': this.foptsLen,
                };
            }

            return {
                'ADR': Boolean(this.fctrl & FCtrlDown.ADR),
                'ACK': Boolean(this.fctrl & FCtrlDown.ACK),
                'FPENDING': Boolean(this.fctrl & FCtrlDown.FPENDING),
                'FOpts length': this.foptsLen,
            };
        }

        getRaw() {
            let raw = concatBytes(this.devaddr, new Uint8Array([this.fctrl]), this.fcnt);
            if (this.fopts !== null) {
                raw = concatBytes(raw, this.fopts);
            }
            if (this.fport) {
                raw = concatBytes(raw, new Uint8Array(this.fport));
                if (this.frmPayload && this.frmPayload.length > 0) {
                    raw = concatBytes(raw, this.frmPayload);
                }
            }
            return raw;
        }

        getMic() { return this.mic; }

        verifyMic() {
            const parser = this.parser;
            const keys = parser.getKeys();
            const devCtx = parser.devCtx;
            const ack = this.getFctrl()['ACK'];

            const version = parser.getVersion();
            const direction = parser.getMhdr().getDirection();

            let confFcnt = 0;
            let key;
            if (version === Version.V11) {
                if (direction === Direction.UP) {
                    key = keys.getKey('FNwkSIntKey');
                } else {
                    key = keys.getKey('SNwkSIntKey');
                    if (ack) {
                        confFcnt = devCtx.fcnt_up;
                    }
                }
            } else {
                key = keys.getKey('NwkSKey');
            }

            const message = concatBytes(
                new Uint8Array([parser.getMhdr().raw]), this.encryptedRaw);
            const msgLength = message.length;
            const devAddr = this.devaddr;

            const fcnt = this.fcntInt;

            const b0 = new Uint8Array([
                0x49,
                confFcnt & 0xFF,
                (confFcnt >> 8) & 0xFF,
                0x00,
                0x00,
                direction,
                devAddr[0],
                devAddr[1],
                devAddr[2],
                devAddr[3],
                fcnt & 0xFF,
                (fcnt >> 8) & 0xFF,
                (fcnt >> 16) & 0xFF,
                (fcnt >> 24) & 0xFF,
                0x00,
                msgLength,
            ]);

            const cmacFCode = cmac(key, concatBytes(b0, message));
            let mic = cmacFCode.subarray(0, 4);

            if (version === Version.V11 && direction === Direction.UP) {
                if (!(devCtx.tx_ch !== null && devCtx.tx_dr !== null)) {
                    throw new Error(
                        'Invalid device context. TxDr and TxCh is not defined.');
                }
                if (ack) {
                    confFcnt = devCtx.fcnt_down;
                }

                const b1 = new Uint8Array([
                    0x49,
                    confFcnt & 0xFF,
                    (confFcnt >> 8) & 0xFF,
                    devCtx.tx_dr & 0xFF,
                    devCtx.tx_ch & 0xFF,
                    direction,
                    devAddr[0],
                    devAddr[1],
                    devAddr[2],
                    devAddr[3],
                    fcnt & 0xFF,
                    (fcnt >> 8) & 0xFF,
                    (fcnt >> 16) & 0xFF,
                    (fcnt >> 24) & 0xFF,
                    0x00,
                    msgLength,
                ]);

                const snwksintkey = keys.getKey('SNwkSIntKey');
                const cmacSCode = cmac(snwksintkey, concatBytes(b1, message));
                mic = concatBytes(cmacSCode.subarray(0, 2), cmacFCode.subarray(0, 2));
            }

            return bytesEqual(mic, this.mic);
        }

        parse() {
            return {
                'DevAddr': toHexStr(this.devaddr),
                'DevAddr(BE)': toBeHexStr(this.devaddr),
                'FCtrl': this.getFctrl(),
                'FCnt': toHexStr(this.fcnt),
                'FCnt(int)': this.fcntInt,
                'FOpts': this.fopts !== null ? toHexStr(this.fopts) : null,
                'FPort': this.fport,
                'FRMPayload': this.frmPayload !== null ? toHexStr(this.frmPayload) : null,
            };
        }
    }

    class LoRaWANParser {
        constructor(packet, keys, devCtx = null, { joinRequest = null, joinEui = null } = {}) {
            if (packet.length < 12) {
                throw new Error('Invalid LoRaWAN packet!');
            }

            this.mhdr = new MHDRParser(packet[0]);
            this.keys = keys;
            this.devCtx = devCtx;
            this.raw = packet;

            switch (this.mhdr.getMtype()) {
                case MType.PROPRIETARY:
                    throw new Error(
                        'Proprietary message type are not supported for parsing!');

                case MType.JOIN_REQUEST:
                    this.payloadParser = new JoinRequestParser(this, packet);
                    break;

                case MType.REJOIN_REQUEST:
                    this.payloadParser = new ReJoinRequestParser(this, packet);
                    break;

                case MType.JOIN_ACCEPT: {
                    if (joinRequest === null) {
                        throw new Error('join_request must be set for JoinAccept!');
                    }

                    const joinReqMhdr = new MHDRParser(joinRequest[0]);
                    switch (joinReqMhdr.getMtype()) {
                        case MType.JOIN_REQUEST:
                            joinRequest = new JoinRequestParser(this, joinRequest);
                            break;

                        case MType.REJOIN_REQUEST:
                            joinRequest = new ReJoinRequestParser(this, joinRequest, joinEui);
                            break;

                        default:
                            throw new Error('Invalid join_request value!');
                    }

                    this.payloadParser = new JoinAcceptParser(this, packet, joinRequest);
                    break;
                }

                default:
                    this.payloadParser = new MACPayloadParser(this, packet);
            }
        }

        getVersion() { return this.devCtx.version; }
        getKeys() { return this.keys; }
        getMhdr() { return this.mhdr; }

        parse() {
            return {
                'MHDR': this.getMhdr().raw,
                'MType': this.getMhdr().getMtype(),
                'MType name': this.getMhdr().getMtypeName(),
                'Direction': this.getMhdr().directionName,
                'Raw payload': toHexStr(this.payloadParser.getRaw()),
                'Parsed payload': this.payloadParser.parse(),
                'MIC': toHexStr(this.payloadParser.getMic()),
                'MIC verify': this.payloadParser.verifyMic(),
            };
        }
    }

    g.LPP = g.LPP || {};
    g.LPP.parser = {
        Keys, DeviceContext, MHDRParser, JoinRequestParser, ReJoinRequestParser,
        JoinAcceptParser, MACPayloadParser, LoRaWANParser,
    };
})(globalThis);
