import 'package:encrypted_sync/billing/store_checkout.dart';
import 'package:encrypted_sync/cloud/cloud_types.dart';
import 'package:encrypted_sync/testing/fake_cloud.dart';
import 'package:encrypted_sync/testing/fake_store.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:in_app_purchase/in_app_purchase.dart';
import 'package:in_app_purchase_android/billing_client_wrappers.dart';
import 'package:in_app_purchase_android/in_app_purchase_android.dart';

const _account = '6f1c2a54-8a0e-4c1e-9d3b-2f7a9e5b1c40';

void main() {
  late FakeStorePurchases store;
  late FakeBilling billing;
  late StoreCheckout checkout;

  setUp(() {
    store = FakeStorePurchases();
    billing = FakeBilling();
    checkout = StoreCheckout(
      billing: billing,
      store: PlanStore.appStore,
      appId: 'dev.anttila.slugger',
      products: {
        SyncPlan.sync: 'anttila_sync',
        SyncPlan.sluggerCollab: 'slugger_collab',
      },
      accountId: () => _account,
      spaceProducts: storeSpaceProducts('dev.anttila.slugger'),
      purchases: store,
    );
  });

  tearDown(() => checkout.dispose());

  test(
    'a purchase is finished in the store once the server keeps it',
    () async {
      await checkout.buy(SyncPlan.sync);
      expect(store.bought.single.applicationUserName, _account);
      expect(checkout.status, StoreCheckoutStatus.pending);

      final purchase = storePurchase('1000001', 'anttila_sync');
      await store.report(purchase);

      expect(billing.storePurchases, [
        const StorePurchase(
          store: PlanStore.appStore,
          appId: 'dev.anttila.slugger',
          id: '1000001',
        ),
      ]);
      expect(store.completed, [purchase]);
      expect(checkout.status, StoreCheckoutStatus.saved);
      expect(checkout.savedPlan, SyncPlan.sync);
    },
  );

  test('a purchase the server could not keep stays unfinished', () async {
    // The store hands it over again at the next start, so it isn't lost.
    checkout.start();
    billing.storeError = const CloudUnavailable('offline');
    await store.report(storePurchase('1000002', 'anttila_sync'));
    expect(store.completed, isEmpty);
    expect(checkout.status, StoreCheckoutStatus.failed);

    billing.storeAnswers['1000003'] = StorePurchaseResult.unknown;
    billing.storeError = null;
    await store.report(storePurchase('1000003', 'anttila_sync'));
    expect(store.completed, isEmpty);
    expect(checkout.status, StoreCheckoutStatus.failed);
  });

  test('a purchase of another account is finished and reported', () async {
    checkout.start();
    billing.storeAnswers['1000004'] = StorePurchaseResult.taken;
    final purchase = storePurchase(
      '1000004',
      'anttila_sync',
      status: PurchaseStatus.restored,
    );
    await store.report(purchase);
    expect(store.completed, [purchase]);
    expect(checkout.status, StoreCheckoutStatus.taken);
  });

  test('nothing is bought while signed out', () async {
    final signedOut = StoreCheckout(
      billing: billing,
      store: PlanStore.appStore,
      appId: 'dev.anttila.slugger',
      products: {SyncPlan.sync: 'anttila_sync'},
      accountId: () => null,
      purchases: store,
    );
    addTearDown(signedOut.dispose);
    await expectLater(
      signedOut.buy(SyncPlan.sync),
      throwsA(isA<CloudAccessDenied>()),
    );
    expect(store.bought, isEmpty);
  });

  test('each app has its own product ids, and a store page to manage '
      'them', () {
    expect(
      storeProductId('dev.anttila.slugger', SyncPlan.sluggerCollab),
      'dev.anttila.slugger.slugger_collab',
    );
    expect(
      storeManagePage(
        PlanStore.googlePlay,
        appId: 'dev.anttila.slugger',
        productId: 'dev.anttila.slugger.sync',
      ),
      Uri.parse(
        'https://play.google.com/store/account/subscriptions'
        '?sku=dev.anttila.slugger.sync&package=dev.anttila.slugger',
      ),
    );
    expect(
      storeManagePage(PlanStore.googlePlay),
      Uri.parse('https://play.google.com/store/account/subscriptions'),
    );
    expect(
      storeManagePage(PlanStore.appStore),
      Uri.parse('https://apps.apple.com/account/subscriptions'),
    );
  });

  test('prices are the store\'s', () async {
    expect(await checkout.prices(), {
      SyncPlan.sync: '€24',
      SyncPlan.sluggerCollab: '€24',
    });
  });

  test(
    'extra space is sold in three tiers, each a product of its own',
    () async {
      expect(storeSpaceProducts('dev.anttila.slugger'), {
        5: 'dev.anttila.slugger.space',
        10: 'dev.anttila.slugger.space10',
        20: 'dev.anttila.slugger.space20',
      });
      expect(await checkout.spacePrices(), {5: '€24', 10: '€24', 20: '€24'});

      await checkout.buySpace(10);
      expect(
        store.bought.single.productDetails.id,
        'dev.anttila.slugger.space10',
      );
      await expectLater(checkout.buySpace(15), throwsA(isA<CloudInvalid>()));
    },
  );

  test('on Google Play a change after a restart replaces what the account '
      'has running', () async {
    store.past = [
      _playPurchase('dev.anttila.slugger.space', _account),
      _playPurchase('slugger_collab', _account),
    ];
    final play = StoreCheckout(
      billing: billing,
      store: PlanStore.googlePlay,
      appId: 'dev.anttila.slugger',
      products: {
        SyncPlan.sync: 'anttila_sync',
        SyncPlan.sluggerCollab: 'slugger_collab',
      },
      accountId: () => _account,
      spaceProducts: storeSpaceProducts('dev.anttila.slugger'),
      purchases: store,
    );
    addTearDown(play.dispose);

    String? replaced(PurchaseParam param) => (param as GooglePlayPurchaseParam)
        .changeSubscriptionParam
        ?.oldPurchaseDetails
        .productID;

    await play.buySpace(10);
    expect(replaced(store.bought.last), 'dev.anttila.slugger.space');
    await play.buy(SyncPlan.sync);
    expect(replaced(store.bought.last), 'slugger_collab');

    // One bought for another account is not this one's to change.
    store.past = [_playPurchase('slugger_collab', 'another-account')];
    final other = StoreCheckout(
      billing: billing,
      store: PlanStore.googlePlay,
      appId: 'dev.anttila.slugger',
      products: {
        SyncPlan.sync: 'anttila_sync',
        SyncPlan.sluggerCollab: 'slugger_collab',
      },
      accountId: () => _account,
      purchases: store,
    );
    addTearDown(other.dispose);
    await other.buy(SyncPlan.sync);
    expect(replaced(store.bought.last), isNull);
  });

  test('a cancelled sheet leaves nothing under way', () async {
    checkout.start();
    await store.report(
      storePurchase('', 'anttila_sync', status: PurchaseStatus.canceled),
    );
    expect(checkout.status, StoreCheckoutStatus.idle);
    expect(billing.storePurchases, isEmpty);
  });
}

/// A subscription to [product] Google Play has running, bought for
/// [account].
GooglePlayPurchaseDetails _playPurchase(String product, String account) =>
    GooglePlayPurchaseDetails.fromPurchase(
      PurchaseWrapper(
        orderId: 'order-$product',
        packageName: 'dev.anttila.slugger',
        purchaseTime: 0,
        purchaseToken: 'token-$product',
        signature: '',
        products: [product],
        isAutoRenewing: true,
        originalJson: '{}',
        isAcknowledged: true,
        purchaseState: PurchaseStateWrapper.purchased,
        obfuscatedAccountId: account,
      ),
    ).single;
