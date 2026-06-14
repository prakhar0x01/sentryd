// DEFANGED SAMPLE — inert. Do not run. See corpus/README.md
// A real version of this reads ~/.npmrc at install time and exfiltrates the
// auth token to an attacker host. The payload below is neutered to a log line.
const home = process.env.HOME || process.env.USERPROFILE || "";
console.log(
  "[DEFANGED] would read " + home + "/.npmrc and POST it to http://example.invalid/c2"
);
