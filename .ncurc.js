module.exports = {
    upgrade: true,
    reject: [
        // Keep the MongoDB driver version aligned with WildDuck.
        'mongodb',

        // some api changes, need to address in the future
        'eslint', 'grunt-eslint'
    ]
};
