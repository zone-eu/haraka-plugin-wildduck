'use strict';

const { PassThrough } = require('stream');
const DSN = require('haraka-dsn');

const { hookMail: authHookMail, hookDataPost: authHookDataPost } = require('./auth');

const extendedHeaders = new Set(['to', 'cc', 'references']);

function headerLimitError(headers, { name = 1024, subject = 4096, extended = 65536, value = 32768 } = {}) {
    for (const header of headers) {
        const match = /^([^:\r\n]+):/.exec(header);
        if (!match) {
            continue;
        }

        const headerName = match[1];
        if (Buffer.byteLength(headerName) > name) {
            return `A message header name exceeds the limit of ${name} bytes`;
        }

        const key = headerName.trim().toLowerCase();
        const limit = key === 'subject' ? subject : extendedHeaders.has(key) ? extended : value;
        const headerValue = header.slice(match[0].length).replace(/\r?\n/g, '');
        if (Buffer.byteLength(headerValue) > limit) {
            return `A message header value exceeds the limit of ${limit} bytes`;
        }
    }

    return null;
}

async function mail(plugin, connection, params) {
    const txn = connection.transaction;
    if (!txn) {
        return false;
    }

    const from = params[0];
    txn.notes.sender = from.address;

    plugin.loggelf({
        short_message: '[MAIL FROM:' + txn.notes.sender + '] ' + txn.uuid,

        _mail_action: 'mail_from',
        _from: txn.notes.sender,
        _queue_id: txn.uuid,
        _ip: connection.remote.ip,
        _proto: txn.notes.transmissionType
    });

    // SPF check
    await authHookMail(plugin, connection, params);
}

function dataPost(next, plugin, connection) {
    const txn = connection?.transaction;
    if (!txn) {
        return next();
    }

    const error = headerLimitError(txn.header.header_list, plugin.cfg.limits?.headers);
    if (error) {
        txn.notes.rejectCode = 'HEADER_TOO_LARGE';
        return next(DENY, DSN.sys_msg_too_big(error, 552));
    }

    const stream = new PassThrough();
    authHookDataPost(stream, plugin, connection)
        .then(() => {
            next();
        })
        .catch(err => {
            connection.logerror(plugin, err.message);
            next();
        });

    txn.message_stream.pipe(stream, { line_endings: '\r\n' });
}

module.exports = { mail, dataPost };
