import 'package:encrypted_sync/cloud/cloud_types.dart';
import 'package:encrypted_sync/testing/fake_cloud.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('an account deleted from this device reads as deleted', () async {
    final auth = FakeAuth();
    await auth.signUp(email: 'a@example.com', password: 'secret12');
    final id = auth.account!.id;
    expect(await auth.accountDeleted(id), isFalse);
    await auth.deleteAccount();
    expect(await auth.accountDeleted(id), isTrue);
    expect(await auth.accountDeleted('someone-else'), isFalse);
  });

  test('offline, the question fails rather than answering no', () async {
    final auth = FakeAuth()..offline = true;
    expect(auth.accountDeleted('a'), throwsA(isA<CloudUnavailable>()));
  });
}
