import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:in_app_purchase/in_app_purchase.dart';
import 'package:in_app_purchase_android/billing_client_wrappers.dart'
    show ReplacementMode;
import 'package:in_app_purchase_android/in_app_purchase_android.dart';

import '../cloud/cloud_services.dart';
import '../cloud/cloud_types.dart';

/// Where a purchase in the store stands, for the account card to show.
enum StoreCheckoutStatus {
  /// Nothing under way.
  idle,

  /// The store's sheet is open, or the payment waits (a family member's
  /// approval, a cash payment).
  pending,

  /// The server is looking the purchase up in the store.
  saving,

  /// The plan is the account's: refresh the subscription to show it.
  saved,

  /// The purchase belongs to another Anttila.dev account: the store account
  /// bought it while signed in to that one.
  taken,

  /// The store or the server said no; [StoreCheckout.error] says why.
  failed,
}

/// The store's product id of [plan] in the app sold as [appId], such as
/// `dev.anttila.slugger.sync`. The App Store wants product ids unique
/// across the developer's apps, so each starts with its app's id; Google
/// Play takes the same ids. The server's `STORE_PRODUCTS` maps them back
/// to plans.
String storeProductId(String appId, SyncPlan plan) => '$appId.${plan.key}';

/// The store's product id of extra space in the app sold as [appId]: one
/// subscription of 5 GB, in a subscription group of its own so it runs
/// beside the plan rather than replacing it.
String storeSpaceProductId(String appId) => '$appId.space';

/// The store's page where the user cancels or changes a plan bought there:
/// Google Play's subscription of [productId] in [appId] (with both given),
/// or else the store's list of the user's subscriptions.
Uri storeManagePage(PlanStore store, {String? appId, String? productId}) =>
    switch (store) {
      PlanStore.googlePlay => Uri.https(
        'play.google.com',
        '/store/account/subscriptions',
        productId == null || appId == null
            ? null
            : {'sku': productId, 'package': appId},
      ),
      PlanStore.appStore => Uri.https(
        'apps.apple.com',
        '/account/subscriptions',
      ),
    };

/// Buying a plan in the app store the app was installed from (Google Play
/// or the App Store), which those stores require of the apps they sell.
///
/// The purchase carries the account's id, so the store ties it to this
/// account; the server then looks it up in the store
/// ([CloudBilling.saveStorePurchase]) and only once it is kept there is it
/// finished in the store. One the server couldn't reach stays unfinished,
/// and the store hands it over again at the next [start], so a purchase is
/// never paid for and lost. Google Play refunds one left unfinished for
/// three days.
///
/// The products are the store's ids for each plan in this app, the same
/// ids the server's `STORE_PRODUCTS` maps to plans.
class StoreCheckout extends ChangeNotifier {
  StoreCheckout({
    required this.billing,
    required this.store,
    required this.appId,
    required this.products,
    required this.accountId,
    this.spaceProduct,
    this.purchases,
  });

  final CloudBilling billing;
  final PlanStore store;

  /// The package or bundle id the app is sold under.
  final String appId;
  final Map<SyncPlan, String> products;

  /// The store's id of extra space in this app ([storeSpaceProductId]), or
  /// null where the store doesn't sell it. It runs beside a plan, so
  /// buying a plan never replaces it, nor it a plan.
  final String? spaceProduct;

  /// The signed-in account's id, a UUID, or null when signed out.
  final String? Function() accountId;

  /// The store's plugin; tests give a fake.
  final InAppPurchase? purchases;
  InAppPurchase get _store => purchases ?? InAppPurchase.instance;

  StreamSubscription<List<PurchaseDetails>>? _updates;

  /// Google Play's running subscriptions, by product, which a change of
  /// plan replaces. The App Store changes within its subscription group by
  /// itself.
  final _owned = <String, GooglePlayPurchaseDetails>{};

  StoreCheckoutStatus get status => _status;
  var _status = StoreCheckoutStatus.idle;

  /// Why the last purchase failed.
  Object? get error => _error;
  Object? _error;

  /// The plan of the purchase last saved.
  SyncPlan? get savedPlan => _savedPlan;
  SyncPlan? _savedPlan;

  /// Starts listening to the store. Purchases left unfinished, from this
  /// run or an earlier one, arrive at once.
  void start() {
    _updates ??= _store.purchaseStream.listen(
      _received,
      onError: (Object error) => _set(StoreCheckoutStatus.failed, error),
    );
  }

  /// Whether the store can sell on this device now.
  Future<bool> available() => _store.isAvailable();

  /// The store's listing of each plan this app sells there, with its price
  /// in the user's currency; a plan the store doesn't offer is left out.
  Future<Map<SyncPlan, ProductDetails>> listings() async {
    final response = await _store.queryProductDetails(products.values.toSet());
    return {
      for (final MapEntry(key: plan, value: id) in products.entries)
        plan: ?_offer(response.productDetails, id),
    };
  }

  /// What each plan costs a year in the store, in the user's currency, as
  /// the store writes it; a free trial doesn't count as the price.
  Future<Map<SyncPlan, String>> prices() async => {
    for (final MapEntry(key: plan, value: details)
        in (await listings()).entries)
      plan: _price(details),
  };

  static String _price(ProductDetails details) {
    if (details is GooglePlayProductDetails) {
      final offers = details.productDetails.subscriptionOfferDetails;
      final index = details.subscriptionIndex;
      if (offers != null && index != null) {
        return offers[index].pricingPhases.last.formattedPrice;
      }
    }
    return details.price;
  }

  /// Opens the store's sheet to buy [plan] for the signed-in account. The
  /// answer comes through [status].
  Future<void> buy(SyncPlan plan) async {
    start();
    final account = accountId();
    if (account == null) throw const CloudAccessDenied('Not signed in');
    final id = products[plan];
    if (id == null) throw CloudInvalid('No ${plan.key} in this store');
    final response = await _store.queryProductDetails({id});
    final details = _offer(response.productDetails, id);
    if (details == null) throw CloudInvalid('The store has no $id');
    final replaced = _owned.entries
        .where((owned) => owned.key != id && owned.key != spaceProduct)
        .map((owned) => owned.value)
        .firstOrNull;
    final PurchaseParam param = store == PlanStore.googlePlay
        ? GooglePlayPurchaseParam(
            productDetails: details,
            applicationUserName: account,
            changeSubscriptionParam: replaced == null
                ? null
                : ChangeSubscriptionParam(
                    oldPurchaseDetails: replaced,
                    replacementMode: ReplacementMode.chargeProratedPrice,
                  ),
          )
        : PurchaseParam(productDetails: details, applicationUserName: account);
    _set(StoreCheckoutStatus.pending);
    if (!await _store.buyNonConsumable(purchaseParam: param)) {
      _set(StoreCheckoutStatus.idle);
    }
  }

  /// Opens the store's sheet to buy 5 GB of extra space for the signed-in
  /// account. The answer comes through [status]; the space counts while a
  /// plan runs.
  Future<void> buySpace() async {
    start();
    final account = accountId();
    if (account == null) throw const CloudAccessDenied('Not signed in');
    final id = spaceProduct;
    if (id == null) throw const CloudInvalid('No extra space in this store');
    final response = await _store.queryProductDetails({id});
    final details = _offer(response.productDetails, id);
    if (details == null) throw CloudInvalid('The store has no $id');
    final PurchaseParam param = store == PlanStore.googlePlay
        ? GooglePlayPurchaseParam(
            productDetails: details,
            applicationUserName: account,
          )
        : PurchaseParam(productDetails: details, applicationUserName: account);
    _set(StoreCheckoutStatus.pending);
    if (!await _store.buyNonConsumable(purchaseParam: param)) {
      _set(StoreCheckoutStatus.idle);
    }
  }

  /// What extra space costs a year in the store, as the store writes it,
  /// or null where the store doesn't offer it.
  Future<String?> spacePrice() async {
    final id = spaceProduct;
    if (id == null) return null;
    final response = await _store.queryProductDetails({id});
    final details = _offer(response.productDetails, id);
    return details == null ? null : _price(details);
  }

  /// Asks the store for the plans bought with its account, as on a new
  /// device; each arrives like a purchase and is kept for this account.
  Future<void> restore() async {
    start();
    await _store.restorePurchases(applicationUserName: accountId());
  }

  Future<void> _received(List<PurchaseDetails> updates) async {
    for (final purchase in updates) {
      switch (purchase.status) {
        case PurchaseStatus.pending:
          _set(StoreCheckoutStatus.pending);
        case PurchaseStatus.canceled:
          await _finish(purchase);
          _set(StoreCheckoutStatus.idle);
        case PurchaseStatus.error:
          await _finish(purchase);
          _set(StoreCheckoutStatus.failed, purchase.error);
        case PurchaseStatus.purchased || PurchaseStatus.restored:
          await _save(purchase);
      }
    }
  }

  /// Sends [purchase] to the server, and finishes it in the store once the
  /// server has decided on it.
  Future<void> _save(PurchaseDetails purchase) async {
    final id = switch (store) {
      PlanStore.googlePlay => purchase.verificationData.serverVerificationData,
      PlanStore.appStore => purchase.purchaseID,
    };
    if (id == null || id.isEmpty) return;
    if (purchase is GooglePlayPurchaseDetails) {
      _owned[purchase.productID] = purchase;
    }
    _set(StoreCheckoutStatus.saving);
    try {
      final result = await billing.saveStorePurchase(
        StorePurchase(store: store, appId: appId, id: id),
      );
      switch (result) {
        case StorePurchaseResult.saved:
          await _finish(purchase);
          _savedPlan = products.entries
              .where((entry) => entry.value == purchase.productID)
              .map((entry) => entry.key)
              .firstOrNull;
          _set(StoreCheckoutStatus.saved);
        case StorePurchaseResult.taken:
          // Another account keeps it; this one has nothing to finish.
          await _finish(purchase);
          _set(StoreCheckoutStatus.taken);
        case StorePurchaseResult.unknown:
          // Left unfinished: Google Play refunds it, and the App Store
          // hands it over again.
          _set(StoreCheckoutStatus.failed, 'The store has no such purchase');
      }
    } on CloudException catch (error) {
      _set(StoreCheckoutStatus.failed, error);
    }
  }

  Future<void> _finish(PurchaseDetails purchase) async {
    if (purchase.pendingCompletePurchase) {
      await _store.completePurchase(purchase);
    }
  }

  /// The listing of product [id] to buy. Google Play lists each offer the
  /// account may take, the base plan last of all; an introductory offer
  /// (a free trial) has more phases than the base plan, so it goes first.
  ProductDetails? _offer(List<ProductDetails> listed, String id) {
    final offers = listed.where((details) => details.id == id).toList();
    int phases(ProductDetails details) {
      if (details is! GooglePlayProductDetails) return 0;
      final offers = details.productDetails.subscriptionOfferDetails;
      final index = details.subscriptionIndex;
      if (offers == null || index == null) return 0;
      return offers[index].pricingPhases.length;
    }

    offers.sort((a, b) => phases(b).compareTo(phases(a)));
    return offers.firstOrNull;
  }

  void _set(StoreCheckoutStatus status, [Object? error]) {
    _status = status;
    _error = error;
    notifyListeners();
  }

  @override
  void dispose() {
    unawaited(_updates?.cancel());
    super.dispose();
  }
}
