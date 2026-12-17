// Regression test for crypto_verify_64: it compared only the first 32 of its
// 64 bytes, so inputs differing only in bytes 32..63 compared equal.
import 'dart:typed_data';

import 'package:pinenacl/tweetnacl.dart';
import 'package:test/test.dart';

void main() {
  test('crypto_verify_64 compares all 64 bytes', () {
    final a = Uint8List.fromList(List.generate(64, (i) => i));
    expect(TweetNaClExt.crypto_verify_64(a, Uint8List.fromList(a)), 0);
    for (var i = 0; i < 64; i++) {
      final b = Uint8List.fromList(a)..[i] ^= 1;
      expect(TweetNaClExt.crypto_verify_64(a, b), isNot(0), reason: 'byte $i');
    }
  });
}
