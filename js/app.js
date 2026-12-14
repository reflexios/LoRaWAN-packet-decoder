(function (g) {
    'use strict';

    const { fromHex } = g.LPP.crypto;
    const { Version } = g.LPP.constants;
    const { Keys, DeviceContext, LoRaWANParser } = g.LPP.parser;

    const VERSION_LABELS = {
        [Version.V10]: {
            'ctx-fcnt-down': 'FCntDown',
            'join-request': 'Join-request packet (hex)',
        },
        [Version.V11]: {
            'ctx-fcnt-down': 'ConfDown',
            'join-request': 'Join-request / ReJoin-request packet (hex)',
        },
    };

    function updateVersionFields() {
        const version = document.getElementById('version').value;
        for (const row of document.querySelectorAll('[data-versions]')) {
            const visible = row.getAttribute('data-versions').split(/\s+/).includes(version);
            row.hidden = !visible;
            for (const input of row.querySelectorAll('input, textarea, select')) {
                input.disabled = !visible;
            }
        }
        for (const [inputId, text] of Object.entries(VERSION_LABELS[version])) {
            document.querySelector(`label[for="${inputId}"]`).textContent = text;
        }
    }

    function renderValue(value) {
        const fragment = document.createDocumentFragment();
        if (value !== null && typeof value === 'object') {
            const dl = document.createElement('dl');
            for (const [key, item] of Object.entries(value)) {
                const dt = document.createElement('dt');
                dt.textContent = key;
                const dd = document.createElement('dd');
                if (typeof item === 'boolean' && key === 'MIC verify') {
                    const span = document.createElement('span');
                    span.className = 'status';
                    span.dataset.status = item ? 'ok' : 'error';
                    span.textContent = String(item);
                    dd.appendChild(span);
                } else {
                    dd.appendChild(renderValue(item));
                }
                dl.appendChild(dt);
                dl.appendChild(dd);
            }
            fragment.appendChild(dl);
        } else {
            fragment.textContent = String(value);
        }
        return fragment;
    }

    function renderResult(result) {
        const container = document.createDocumentFragment();
        container.appendChild(renderValue(result));
        return container;
    }

    function readOptionalHex(element) {
        if (element.disabled) return null;
        const value = element.value.trim();
        return value === '' ? null : fromHex(value);
    }

    function readOptionalInt(element) {
        if (element.disabled) return null;
        const value = element.value.trim();
        return value === '' ? null : Number.parseInt(value, 10);
    }

    function readInputs() {
        return {
            packet: document.getElementById('packet').value,
            version: document.getElementById('version').value,
            keys: new Keys({
                nwkkey: readOptionalHex(document.getElementById('key-nwkkey')),
                appkey: readOptionalHex(document.getElementById('key-appkey')),
                nwkskey: readOptionalHex(document.getElementById('key-nwkskey')),
                snwksintkey: readOptionalHex(document.getElementById('key-snwksintkey')),
                fnwksintkey: readOptionalHex(document.getElementById('key-fnwksintkey')),
                nwksenckey: readOptionalHex(document.getElementById('key-nwksenckey')),
                appskey: readOptionalHex(document.getElementById('key-appskey')),
            }),
            devCtx: new DeviceContext({
                fcnt_up: readOptionalInt(document.getElementById('ctx-fcnt-up')),
                version: document.getElementById('version').value,
                fcnt_down: readOptionalInt(document.getElementById('ctx-fcnt-down')),
                n_fcnt_down: readOptionalInt(document.getElementById('ctx-n-fcnt-down')),
                a_fcnt_down: readOptionalInt(document.getElementById('ctx-a-fcnt-down')),
                tx_dr: readOptionalInt(document.getElementById('ctx-tx-dr')),
                tx_ch: readOptionalInt(document.getElementById('ctx-tx-ch')),
                legacy_fopts: !document.getElementById('ctx-legacy-fopts').disabled
                    && document.getElementById('ctx-legacy-fopts').checked,
            }),
            joinRequest: readOptionalHex(document.getElementById('join-request')),
            joinEui: readOptionalHex(document.getElementById('join-eui')),
        };
    }

    function decode() {
        const errorArea = document.getElementById('error');
        const resultArea = document.getElementById('result');
        errorArea.textContent = '';
        resultArea.textContent = '';

        try {
            const inputs = readInputs();
            const parser = new LoRaWANParser(
                fromHex(inputs.packet),
                inputs.keys,
                inputs.devCtx,
                { joinRequest: inputs.joinRequest, joinEui: inputs.joinEui },
            );
            resultArea.appendChild(renderResult(parser.parse()));
        } catch (error) {
            errorArea.textContent = error.message;
        }
    }

    g.LPP = g.LPP || {};
    g.LPP.app = { decode, renderResult, updateVersionFields };

    document.getElementById('version').addEventListener('change', updateVersionFields);
    updateVersionFields();

    document.getElementById('decoder-form').addEventListener('submit', (event) => {
        event.preventDefault();
        decode();
    });
})(globalThis);
