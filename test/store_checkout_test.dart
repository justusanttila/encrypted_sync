import 'dart:async';

import 'package:encrypted_sync/billing/store_checkout.dart';
import 'package:encrypted_sync/cloud/cloud_types.dart';
import 'package:encrypted_sync/testing/fake_cloud.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:in_app_purchase/in_app_purchase.dart';

const _account = '6f1c2a54-8a0e-4c1e-9d3b-2f7a9e5b1c40';

void main() {
  late _FakeStore store;
  late FakeBilling billing;
  late StoreCheckout checkout;

  setUp(() {
    store = _FakeStore();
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

      final purchase = _purchase('1000001', 'anttila_sync');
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
    await store.report(_purchase('1000002', 'anttila_sync'));
    expect(store.completed, isEmpty);
    expect(checkout.status, StoreCheckoutStatus.failed);

    billing.storeAnswers['1000003'] = StorePurchaseResult.unknown;
    billing.storeError = null;
    await store.report(_purchase('1000003', 'anttila_sync'));
    expect(store.completed, isEmpty);
    expect(checkout.status, StoreCheckoutStatus.failed);
  });

  test('a purchase of another account is finished and reported', () async {
    checkout.start();
    billing.storeAnswers['1000004'] = StorePurchaseResult.taken;
    final purchase = _purchase(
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

  test('a cancelled sheet leaves nothing under way', () async {
    checkout.start();
    await store.report(
      _purchase('', 'anttila_sync', status: PurchaseStatus.canceled),
    );
    expect(checkout.status, StoreCheckoutStatus.idle);
    expect(billing.storePurchases, isEmpty);
  });
}

PurchaseDetails _purchase(
  String id,
  String product, {
  PurchaseStatus status = PurchaseStatus.purchased,
}) => PurchaseDetails(
  purchaseID: id,
  productID: product,
  verificationData: PurchaseVerificationData(
    localVerificationData: '',
    serverVerificationData: 'jws-$id',
    source: 'app_store',
  ),
  transactionDate: null,
  status: status,
)..pendingCompletePurchase = true;

class _FakeStore implements InAppPurchase {
  final _updates = StreamController<List<PurchaseDetails>>.broadcast();
  final bought = <PurchaseParam>[];
  final completed = <PurchaseDetails>[];

  /// The store reports [purchase], and its handling settles.
  Future<void> report(PurchaseDetails purchase) async {
    _updates.add([purchase]);
    await pumpEventQueue();
  }

  @override
  Stream<List<PurchaseDetails>> get purchaseStream => _updates.stream;

  @override
  Future<bool> isAvailable() async => true;

  @override
  Future<ProductDetailsResponse> queryProductDetails(
    Set<String> identifiers,
  ) async => ProductDetailsResponse(
    productDetails: [
      for (final id in identifiers)
        ProductDetails(
          id: id,
          title: id,
          description: '',
          price: '€24',
          rawPrice: 24,
          currencyCode: 'EUR',
        ),
    ],
    notFoundIDs: const [],
  );

  @override
  Future<bool> buyNonConsumable({required PurchaseParam purchaseParam}) async {
    bought.add(purchaseParam);
    return true;
  }

  @override
  Future<void> completePurchase(PurchaseDetails purchase) async {
    completed.add(purchase);
  }

  @override
  Future<void> restorePurchases({String? applicationUserName}) async {}

  @override
  Object? noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
