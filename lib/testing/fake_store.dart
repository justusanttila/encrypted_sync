import 'dart:async';

import 'package:in_app_purchase/in_app_purchase.dart';
import 'package:in_app_purchase_android/in_app_purchase_android.dart';

/// A purchase as the store reports it: [id] is the App Store's transaction
/// id, and the purchase waits to be finished.
PurchaseDetails storePurchase(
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

/// The store's plugin for tests of a StoreCheckout: it lists every product
/// asked for at the same price, keeps what was bought and finished, and
/// reports what a test sends. See StoreCheckout.
class FakeStorePurchases implements InAppPurchase {
  final _updates = StreamController<List<PurchaseDetails>>.broadcast();
  final bought = <PurchaseParam>[];
  final completed = <PurchaseDetails>[];

  /// What the store account has running on Google Play.
  List<GooglePlayPurchaseDetails> past = [];

  /// The store reports [purchase]. In a widget test, pump after it.
  void send(PurchaseDetails purchase) => _updates.add([purchase]);

  /// The store reports [purchase], and its handling settles.
  Future<void> report(PurchaseDetails purchase) async {
    send(purchase);
    for (var i = 0; i < 20; i++) {
      await Future<void>.delayed(Duration.zero);
    }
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

  /// Google Play's own part is answered here, as the plugin doesn't export
  /// the type its method is declared with.
  @override
  Object? noSuchMethod(Invocation invocation) =>
      invocation.memberName == #getPlatformAddition
      ? _FakePlayAddition(this)
      : super.noSuchMethod(invocation);
}

class _FakePlayAddition implements InAppPurchaseAndroidPlatformAddition {
  _FakePlayAddition(this._store);

  final FakeStorePurchases _store;

  @override
  Future<QueryPurchaseDetailsResponse> queryPastPurchases({
    String? applicationUserName,
  }) async => QueryPurchaseDetailsResponse(pastPurchases: _store.past);

  @override
  Object? noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
