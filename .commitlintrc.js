module.exports = {
    extends: ['@commitlint/config-conventional'],
    rules: {
        'body-max-line-length': [0],
    },
    // GitHub uses this message when it merges from a temporary private fork, and it can't be changed.
    // The merged commits are still linted
    ignores: [(message) => /^Merge commit from fork(\r?\n|$)/.test(message)],
};
