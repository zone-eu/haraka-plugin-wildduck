'use strict';

const { MongoClient } = require('mongodb');
const Redis = require('ioredis');
const UserHandler = require('@zone-eu/wildduck/lib/user-handler');
const MessageHandler = require('@zone-eu/wildduck/lib/message-handler');
const { SettingsHandler } = require('@zone-eu/wildduck/lib/settings-handler');
const counters = require('@zone-eu/wildduck/lib/counters');
const tools = require('@zone-eu/wildduck/lib/tools');

const legacyMongoOptions = new Set(['usenewurlparser', 'useunifiedtopology', 'keepalive']);

function stripLegacyMongoOptions(url) {
    // Parse only the query to preserve replica set host lists.
    return url.replace(/^([^?#]*)\?([^#]*)/, (original, base, query) => {
        const options = new URLSearchParams(`?${query}`);
        const legacyKeys = [...options.keys()].filter(key => legacyMongoOptions.has(key.toLowerCase()));
        if (!legacyKeys.length) {
            return original;
        }

        for (const key of legacyKeys) {
            options.delete(key);
        }

        return options.size ? `${base}?${options}` : base;
    });
}

module.exports.connect = async config => {
    const clients = [];
    const connect = async url => {
        const client = await MongoClient.connect(stripLegacyMongoOptions(url));
        clients.push(client);
        return client;
    };

    let redis;
    try {
        const client = await connect(config.mongo.url);
        const database = client.db();
        const getDatabase = async nameOrUrl => {
            if (!nameOrUrl) {
                return database;
            }
            if (/[:/]/.test(nameOrUrl)) {
                return (await connect(nameOrUrl)).db();
            }
            return client.db(nameOrUrl);
        };

        const gridfs = await getDatabase(config.mongo.gridfs);
        const users = await getDatabase(config.mongo.users);
        const senderDb = await getDatabase(config.mongo.sender);
        redis = new Redis(tools.redisConfig(config.redis));

        return {
            database,
            gridfs,
            users,
            senderDb,
            redis,
            messageHandler: new MessageHandler({ database, users, redis, gridfs, attachments: config.attachments }),
            userHandler: new UserHandler({ database, users, redis, gridfs }),
            settingsHandler: new SettingsHandler({ db: database }),
            ttlcounter: counters(redis).ttlcounter
        };
    } catch (err) {
        redis?.disconnect();
        await Promise.allSettled(clients.map(client => client.close()));
        throw err;
    }
};
