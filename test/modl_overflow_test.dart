// Regression test for _modL: crypto_sign accumulates S in an Int32List, and
// for large secret scalars 16 * x[i] * L[k] in _modL exceeded 2^31 before it
// was stored, so it wrapped to 32 bits and the signature's S was wrong (the
// signature then failed verification). TweetNaCl's reference keeps x as i64.
//
// The inputs: an extended (expanded) signing key whose scalar is the largest
// value clamping allows, and the eight-byte big-endian counters below as
// messages - the first 20 of the first 47,929 counters that produced a wrong
// S before the fix. Each signature must now verify.
import 'package:pinenacl/ed25519.dart';
import 'package:pinenacl/tweetnacl.dart';
import 'package:test/test.dart';

const _prefix =
    '1f5d4dd294ee47cab3816263df385ce40f1e071321b941482b12d314ff1b2c50';

const _counters = [
  1306,
  2646,
  5254,
  5824,
  9798,
  9830,
  10663,
  14796,
  16086,
  22336,
  23384,
  26283,
  28151,
  33563,
  42473,
  45948,
  46478,
  47314,
  47383,
  47928,
];

Uint8List _hex(String s) => Uint8List.fromList(List.generate(
    s.length ~/ 2, (i) => int.parse(s.substring(2 * i, 2 * i + 2), radix: 16)));

void main() {
  test('large scalars: crypto_sign gives signatures that verify', () {
    final scalar = Uint8List(32)..fillRange(0, 32, 0xff);
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    final pk = Uint8List(32);
    TweetNaClExt.crypto_scalar_base(pk, scalar);
    final sk = Uint8List(96)
      ..setRange(0, 32, scalar)
      ..setRange(32, 64, _hex(_prefix))
      ..setRange(64, 96, pk);

    for (final counter in _counters) {
      final message = Uint8List(8);
      var rest = counter;
      for (var i = 7; i >= 0; i--) {
        message[i] = rest % 256;
        rest = rest ~/ 256;
      }
      final sm = Uint8List(message.length + 64);
      TweetNaCl.crypto_sign(sm, -1, message, 0, message.length, sk,
          extended: true);
      final signature = Signature(sm.sublist(0, 64));
      expect(
          VerifyKey(pk).verify(signature: signature, message: message), isTrue,
          reason: 'counter $counter');
    }
  });
}
