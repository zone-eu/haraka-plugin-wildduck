'use strict';

const assert = require('node:assert/strict');
const { Readable } = require('node:stream');
const { test } = require('node:test');
const { hook_data_post: dataPost } = require('..');

global.DENY = 902;

function checkHeaders(headers, limits) {
    const transaction = {
        header: {
            header_list: headers,
            get: () => '',
            get_all: () => []
        },
        notes: {},
        message_stream: Readable.from(['\r\nMessage body\r\n'])
    };
    const connection = { transaction, auth_results() {}, logerror() {} };
    return new Promise(resolve => {
        dataPost.call(
            { cfg: { limits }, loggelf() {} },
            (...result) => {
                if (result.length) {
                    assert.equal(transaction.notes.rejectCode, 'HEADER_TOO_LARGE');
                }
                resolve(result);
            },
            connection
        );
    });
}

for (const [name, limit] of [
    ['sUbJeCt', 4096],
    ['To', 65536],
    ['Cc', 65536],
    ['References', 65536],
    ['X-Custom', 32768]
]) {
    test(`enforces the ${name} value limit at ${limit} bytes`, async () => {
        assert.deepEqual(await checkHeaders([`${name}: ${'a'.repeat(limit - 1)}\n`]), []);
        const [action, response] = await checkHeaders([`${name}: ${'a'.repeat(limit)}\n`]);
        assert.equal(action, DENY);
        assert.equal(response.code, 552);
        assert.equal(response.reply, `5.3.4 A message header value exceeds the limit of ${limit} bytes`);
    });
}

test('enforces the header name limit at 1024 bytes', async () => {
    assert.deepEqual(await checkHeaders([`${'X'.repeat(1024)}: value\n`]), []);
    const [action, response] = await checkHeaders([`${'X'.repeat(1025)}: value\n`]);
    assert.equal(action, DENY);
    assert.equal(response.reply, '5.3.4 A message header name exceeds the limit of 1024 bytes');
});

test('counts UTF-8 bytes across folds and checks repeated fields individually', async () => {
    const first = `Subject: ${'é'.repeat(2047)}\r\n`;
    const atLimit = `${first}\t\r\n`;
    assert.deepEqual(await checkHeaders([atLimit, atLimit]), []);
    const [action] = await checkHeaders([atLimit, `${first}\té\r\n`]);
    assert.equal(action, DENY);
});

test('uses configured overrides and defaults for omitted limits', async () => {
    const limits = { headers: { subject: 5 } };
    assert.deepEqual(await checkHeaders(['Subject: test\n', 'X-Custom: longer\n'], limits), []);
    const [action, response] = await checkHeaders(['Subject: tests\n'], limits);
    assert.equal(action, DENY);
    assert.equal(response.reply, '5.3.4 A message header value exceeds the limit of 5 bytes');
});
