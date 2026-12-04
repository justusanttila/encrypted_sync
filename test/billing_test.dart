import 'package:encrypted_sync/cloud/cloud_types.dart';
import 'package:encrypted_sync/testing/fake_cloud.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('plans are named as the server names them', () {
    expect(SyncPlan.ofKey('sync'), SyncPlan.sync);
    expect(SyncPlan.ofKey('slugger_collab'), SyncPlan.sluggerCollab);
    // A subscription to one app, granted by hand, is no plan.
    expect(SyncPlan.ofKey('chapterai'), isNull);
    expect(SyncPlan.ofKey(null), isNull);
  });

  test('a free app shares and syncs without a plan', () {
    expect(SyncSubscription.free.allowed, isTrue);
    expect(SyncSubscription.free.collab, isTrue);
    expect(SyncSubscription.free.collabRequired, isFalse);
  });

  test('buying Sync syncs every app, and Collab adds sharing', () async {
    final billing = FakeBilling()
      ..subscriptions['slugger'] = const SyncSubscription(
        required: true,
        allowed: false,
        collabRequired: true,
        collab: false,
      )
      ..subscriptions['chapterai'] = const SyncSubscription(
        required: true,
        allowed: false,
      );

    final checkout = await billing.checkoutPlan(SyncPlan.sync);
    expect(checkout, Uri.parse('https://polar.test/checkout/sync'));
    await billing.refreshSubscription();
    expect(billing.subscriptions['chapterai']!.allowed, isTrue);
    expect(billing.subscriptions['slugger']!.allowed, isTrue);
    expect(billing.subscriptions['slugger']!.collab, isFalse);
    expect(await billing.paidPlans(), [
      isA<PaidPlan>().having((p) => p.plan, 'plan', SyncPlan.sync),
    ]);

    // The account changes its plan: nothing to pay in the browser.
    expect(await billing.checkoutPlan(SyncPlan.sluggerCollab), isNull);
    await billing.refreshSubscription();
    expect(billing.subscriptions['slugger']!.collab, isTrue);
    expect(billing.subscriptions['slugger']!.plan, SyncPlan.sluggerCollab);

    // Asking for the plan it has changes nothing.
    expect(await billing.checkoutPlan(SyncPlan.sluggerCollab), isNull);
  });
}
