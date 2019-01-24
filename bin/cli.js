#!/usr/bin/env node
/**
 * @file cli.js
 * @description CLI for jwttool — encode, decode, and verify JWT tokens.
 * @author idirdev
 */

'use strict';

const { encode, decode, verify } = require('../src/index.js');

const args = process.argv.slice(2);
const command = args[0];

/**
 * Prints usage information and exits.
 */
function usage() {
  console.log([
    'Usage:',
    '  jwttool encode --payload '{"sub":"123"}' --secret <key> [--alg HS256] [--exp 1h]',
    '  jwttool decode <token>',
    '  jwttool verify <token> --secret <key>',
  ].join('\n'));
  process.exit(1);
}

/**
 * Parses CLI flags into a key-value map.
 * @param {string[]} argv - Argument array.
 * @returns {Object} Parsed flags.
 */
function parseFlags(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith('--')) {
      flags[argv[i].slice(2)] = argv[i + 1] || true;
      i++;
    }
  }
  return flags;
}

if (command === 'encode') {
  const flags = parseFlags(args.slice(1));
  if (!flags.payload || !flags.secret) usage();
  let payload;
  try { payload = JSON.parse(flags.payload); } catch { console.error('Invalid JSON payload'); process.exit(1); }
  const opts = {};
  if (flags.alg) opts.algorithm = flags.alg;
  if (flags.exp) opts.expiresIn = flags.exp;
  try {
    console.log(encode(payload, flags.secret, opts));
  } catch (e) { console.error(e.message); process.exit(1); }

} else if (command === 'decode') {
  const token = args[1];
  if (!token) usage();
  try {
    console.log(JSON.stringify(decode(token), null, 2));
  } catch (e) { console.error(e.message); process.exit(1); }

} else if (command === 'verify') {
  const token = args[1];
  const flags = parseFlags(args.slice(2));
  if (!token || !flags.secret) usage();
  try {
    console.log(JSON.stringify(verify(token, flags.secret), null, 2));
  } catch (e) { console.error(e.message); process.exit(1); }

} else {
  usage();
}
