// Where the signed-in browser state and the new admin password are kept,
// private to this user. CI points it at the runner's temporary folder.
export const stateDir = process.env.QR_E2E_STATE ?? "test-results/.state";
