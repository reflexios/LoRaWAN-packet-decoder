(function (g) {
    'use strict';

    const HEX_RE = /^[0-9a-fA-F]*$/;

    function fromHex(hex) {
        const compact = String(hex).replace(/[\t\n\v\f\r ]/g, '');
        if (!HEX_RE.test(compact)) {
            let i = 0;
            while (i < compact.length && /[0-9a-fA-F]/.test(compact[i])) i++;
            throw new Error(`non-hexadecimal number found in fromhex() arg at position ${i}`);
        }
        if (compact.length % 2 !== 0) {
            throw new Error('fromhex() arg must contain an even number of hexadecimal digits');
        }
        const out = new Uint8Array(compact.length / 2);
        for (let i = 0; i < out.length; i++) {
            out[i] = parseInt(compact.slice(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    function toHex(bytes) {
        let out = '';
        for (const b of bytes) {
            out += b.toString(16).padStart(2, '0');
        }
        return out.toUpperCase();
    }

    function concatBytes(...arrays) {
        const total = arrays.reduce((sum, arr) => sum + arr.length, 0);
        const out = new Uint8Array(total);
        let offset = 0;
        for (const arr of arrays) {
            out.set(arr, offset);
            offset += arr.length;
        }
        return out;
    }

    function aesjs() {
        if (!g.aesjs) {
            throw new Error('aes-js vendor script is not loaded');
        }
        return g.aesjs;
    }

    function aesEcb(key, block, decrypt = false) {
        const cipher = new (aesjs().ModeOfOperation.ecb)(key);
        return new Uint8Array(decrypt ? cipher.decrypt(block) : cipher.encrypt(block));
    }

    function deriveKey(key, block, decrypt = false) {
        return aesEcb(key, block, decrypt);
    }

    function getJsIntKey(nwkKey, devEui) {
        const block = new Uint8Array(16);
        block[0] = 0x06;
        block.set(devEui.subarray(0, 8), 1);
        return deriveKey(nwkKey, block);
    }

    function getJsEncKey(nwkKey, devEui) {
        const block = new Uint8Array(16);
        block[0] = 0x05;
        block.set(devEui.subarray(0, 8), 1);
        return deriveKey(nwkKey, block);
    }

    function xor(data, key) {
        const out = new Uint8Array(data.length);
        for (let i = 0; i < data.length; i++) {
            out[i] = data[i] ^ key[i % key.length];
        }
        return out;
    }

    function leftShift1(block) {
        const out = new Uint8Array(16);
        let carry = 0;
        for (let i = 15; i >= 0; i--) {
            const val = block[i];
            out[i] = ((val << 1) & 0xff) | carry;
            carry = val >>> 7;
        }
        return { out, carry };
    }

    function cmac(key, message) {
        const zero = new Uint8Array(16);
        const l = aesEcb(key, zero);
        const k1Shift = leftShift1(l);
        const k1 = k1Shift.out;
        if (k1Shift.carry) k1[15] ^= 0x87;
        const k2Shift = leftShift1(k1);
        const k2 = k2Shift.out;
        if (k2Shift.carry) k2[15] ^= 0x87;

        const n = Math.max(1, Math.ceil(message.length / 16));
        const complete = message.length > 0 && message.length % 16 === 0;
        const last = new Uint8Array(16);
        const rem = message.length % 16;
        if (complete) {
            last.set(message.subarray((n - 1) * 16, n * 16));
            for (let i = 0; i < 16; i++) last[i] ^= k1[i];
        } else {
            if (message.length > 0) {
                last.set(message.subarray((n - 1) * 16));
            }
            last[rem] = 0x80;
            for (let i = 0; i < 16; i++) last[i] ^= k2[i];
        }

        const cipher = new (aesjs().ModeOfOperation.ecb)(key);
        let x = new Uint8Array(16);
        for (let i = 0; i < n - 1; i++) {
            const block = message.subarray(i * 16, (i + 1) * 16);
            const mixed = new Uint8Array(16);
            for (let j = 0; j < 16; j++) mixed[j] = x[j] ^ block[j];
            x = new Uint8Array(cipher.encrypt(mixed));
        }
        for (let j = 0; j < 16; j++) x[j] ^= last[j];
        return new Uint8Array(cipher.encrypt(x));
    }

    function decryptFOpts(key, direction, devAddr, fcnt, fopts, legacy, fport = null) {
        let byte4 = 0x00;
        let byte15 = 0x00;
        if (!legacy) {
            byte15 = 0x01;
            byte4 = (direction === 1 && fport !== null && fport > 0) ? 0x02 : 0x01;
        }
        const blockA = new Uint8Array(16);
        blockA[0] = 0x01;
        blockA[4] = byte4;
        blockA[5] = direction;
        blockA.set(devAddr.subarray(0, 4), 6);
        new DataView(blockA.buffer).setUint32(10, fcnt >>> 0, true);
        blockA[15] = byte15;
        return xor(fopts, aesEcb(key, blockA));
    }

    g.LPP = g.LPP || {};
    g.LPP.crypto = {
        fromHex, toHex, concatBytes, aesEcb, deriveKey,
        getJsIntKey, getJsEncKey, xor, cmac, decryptFOpts,
    };
})(globalThis);
