// SPDX-License-Identifier: Apache-2.0

// Package normalise turns the text of a call into the form that the detection
// rules are written for, and finds text that is hidden in encodings.
//
// One value gives one main view and any number of further views. Hidden views are
// text in base64 and text in Unicode tag characters. Other readings of the same
// text are views of their own, too: with JSON escapes decoded when the text is not
// JSON as a whole, without HTML tags, and with the last letter of terminal codes
// kept. Every view goes through the same steps:
//
//  1. escapes of JSON sent as text
//  2. terminal codes, NFKC, removal of invisible characters
//  3. HTML entities and percent escapes, up to [MaxPasses] times, with step 2
//     after each pass
//  4. the search for base64, which gives new views up to [MaxDepth] levels deep
//  5. Latin letters for look-alikes in words that mix alphabets
//  6. plain quotes, lower case, and one separator for each run of white space: a
//     line feed when the run holds a line break, a space otherwise
//
// A view is for matching only. It is never sent on, because the steps destroy
// characters that languages and emoji need.
//
// The work for one call is bounded. Over a limit the result is [ErrTooLarge]
// and never a shorter view, so the caller can deny what it did not see.
package normalise
