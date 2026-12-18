function setupAppApi(app, ctx) {
  const {
    users, payments, cards, revenue, config,
    FILES, saveJSON, JWT_SECRET,
    findUserByDevice, findUserById, isPremiumActive, publicUser,
    crypto, jwt,
    pickBank, buildQrUrl, fetchSepayTransactions, txAmountIn, txContent,
    parseRef, processTx, seenTxIds,
    nappayPost, nappayCheckSign, nappayCreditUser, nappayChargingSign, nappayTelcoName,
  } = ctx;

  function amtFmt(n) {
    return new Intl.NumberFormat('vi-VN').format(Math.round(n || 0)) + 'đ';
  }

  function formatDate(ts) {
    const d = new Date(ts);
    const dd = String(d.getDate()).padStart(2, '0');
    const mm = String(d.getMonth() + 1).padStart(2, '0');
    const yyyy = d.getFullYear();
    const HH = String(d.getHours()).padStart(2, '0');
    const MM = String(d.getMinutes()).padStart(2, '0');
    return `${dd}/${mm}/${yyyy} ${HH}:${MM}`;
  }

  function signUserToken(user) {
    return jwt.sign(
      { device_id: user.device_id, uid: user.id, tv: user.tokenVersion || 0 },
      JWT_SECRET,
      { expiresIn: '30d', algorithm: 'HS256' }
    );
  }

  function verifyUserToken(token) {
    return jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
  }

  function authApp(req) {
    const token = (req.headers.authorization || '').replace('Bearer ', '')
      || req.query.token
      || (req.body && req.body.token);
    const deviceId = req.query.device_id
      || req.headers['x-device-id']
      || (req.body && req.body.device_id);
    if (!token || !deviceId) return { error: 'MISSING_AUTH' };
    let decoded;
    try { decoded = verifyUserToken(token); }
    catch (e) { return { error: 'INVALID_TOKEN' }; }
    if (decoded.device_id !== deviceId) return { error: 'DEVICE_MISMATCH' };
    const user = findUserByDevice(deviceId);
    if (!user) return { error: 'USER_NOT_FOUND' };
    if (user.revoked) return { error: 'ACCOUNT_REVOKED' };
    if ((decoded.tv || 0) !== (user.tokenVersion || 0)) return { error: 'TOKEN_REVOKED' };
    return { user, token, decoded };
  }

  function buildState(user) {
    const now = Date.now();
    const premium = isPremiumActive(user);
    const premiumExpiry = user.premiumExpiry || null;
    let premiumType = null;
    if (premium) premiumType = premiumExpiry ? 'timed' : 'lifetime';

    const coinValue = config.coinValueVND || 1000;
    const coinPerReq = config.coinPerRequest || 0;
    const canUseApi = premium && (coinPerReq === 0 || (user.coins || 0) >= coinPerReq);

    let blockedReason = null;
    if (user.revoked) blockedReason = 'ACCOUNT_REVOKED';
    else if (!premium) blockedReason = 'PREMIUM_REQUIRED';
    else if (coinPerReq > 0 && (user.coins || 0) < coinPerReq) blockedReason = 'INSUFFICIENT_COINS';

    return {
      user: {
        id: user.id,
        device_id: user.device_id,
        username: user.username,
        created_at: user.createdAt,
        last_login: user.lastLogin,
        revoked: !!user.revoked,
      },
      premium: {
        active: premium,
        type: premiumType,
        expires_at: premiumExpiry,
        expires_in_seconds: premiumExpiry ? Math.max(0, Math.floor((premiumExpiry - now) / 1000)) : null,
      },
      coins: {
        balance: user.coins || 0,
        coin_value_vnd: coinValue,
        coin_per_request: coinPerReq,
        max_requests: coinPerReq > 0 ? Math.floor((user.coins || 0) / coinPerReq) : null,
      },
      stats: {
        total_requests: user.totalRequests || 0,
        total_spent_coins: user.totalSpent || 0,
      },
      features: {
        can_use_api: canUseApi && !user.revoked,
        can_use_bank: !user.revoked,
        can_use_card: !!config.nappay.enabled && !user.revoked,
        blocked_reason: blockedReason,
      },
      server: {
        time: now,
        coin_per_request: coinPerReq,
        coin_value_vnd: coinValue,
        nappay_enabled: !!config.nappay.enabled,
        banks_available: config.banks.filter(b => b.enabled).length,
        telcos_available: (config.nappay.telcos || []).filter(t => t.enabled).length,
      },
    };
  }

  app.post('/api/app/login', (req, res) => {
    const { device_id, username } = req.body || {};
    if (!device_id) return res.status(400).json({ success: false, error: 'DEVICE_ID_REQUIRED' });
    if (typeof device_id !== 'string' || device_id.length < 4 || device_id.length > 128) {
      return res.status(400).json({ success: false, error: 'INVALID_DEVICE_ID' });
    }

    let user = findUserByDevice(device_id);
    let created = false;
    if (user && user.revoked) {
      return res.status(403).json({ success: false, error: 'ACCOUNT_REVOKED' });
    }
    if (!user) {
      user = {
        id: crypto.randomBytes(8).toString('hex'),
        device_id,
        username: username || `user_${device_id.slice(0, 6)}`,
        premium: false,
        premiumExpiry: null,
        coins: config.defaultCoins,
        note: '',
        createdAt: Date.now(),
        lastLogin: Date.now(),
        totalRequests: 0,
        totalSpent: 0,
        tokenVersion: 0,
        revoked: false,
      };
      users.push(user);
      created = true;
    } else {
      user.lastLogin = Date.now();
    }
    saveJSON(FILES.users, users);

    const token = signUserToken(user);
    const decoded = jwt.decode(token);

    res.json({
      success: true,
      token,
      device_id,
      is_new_account: created,
      state: buildState(user),
      token_info: {
        issued_at: Date.now(),
        expires_at: decoded.exp * 1000,
        ttl_seconds: decoded.exp - Math.floor(Date.now() / 1000),
      },
    });
  });

  app.get('/api/app/state', (req, res) => {
    const a = authApp(req);
    if (a.error) return res.status(401).json({ success: false, error: a.error });
    res.json({ success: true, state: buildState(a.user) });
  });

  app.get('/api/app/check', (req, res) => {
    const a = authApp(req);
    if (a.error) return res.status(401).json({ success: false, error: a.error });
    const user = a.user;
    const premium = isPremiumActive(user);
    const coinPerReq = config.coinPerRequest || 0;
    const canUseApi = premium && (coinPerReq === 0 || (user.coins || 0) >= coinPerReq) && !user.revoked;

    let blockedReason = null;
    if (user.revoked) blockedReason = 'ACCOUNT_REVOKED';
    else if (!premium) blockedReason = 'PREMIUM_REQUIRED';
    else if (coinPerReq > 0 && (user.coins || 0) < coinPerReq) blockedReason = 'INSUFFICIENT_COINS';

    res.json({
      success: true,
      can_use_api: canUseApi,
      blocked_reason: blockedReason,
      premium: {
        active: premium,
        type: premium ? (user.premiumExpiry ? 'timed' : 'lifetime') : null,
        expires_at: user.premiumExpiry || null,
        expires_in_seconds: user.premiumExpiry ? Math.max(0, Math.floor((user.premiumExpiry - Date.now()) / 1000)) : null,
      },
      coins: {
        balance: user.coins || 0,
        coin_per_request: coinPerReq,
        max_requests: coinPerReq > 0 ? Math.floor((user.coins || 0) / coinPerReq) : null,
      },
    });
  });

  app.get('/api/app/package/list', (req, res) => {
    const pkgs = (config.packages || []).filter(p => p.enabled).map(p => ({
      id: p.id,
      name: p.name,
      duration_days: p.duration_days,
      price_coins: p.price_coins,
      badge: p.badge || null,
    }));
    res.json({ success: true, packages: pkgs });
  });

  app.post('/api/app/package/buy', (req, res) => {
    console.log(`[pkg-buy] req ip=${req.ip} pkg=${req.body?.package_id || '?'}`);
    const a = authApp(req);
    if (a.error) {
      console.log(`[pkg-buy] auth fail: ${a.error}`);
      return res.status(401).json({ success: false, error: a.error });
    }
    const user = a.user;
    const { package_id } = req.body || {};
    if (!package_id) {
      return res.status(400).json({ ok: false, success: false, error: 'PACKAGE_ID_REQUIRED' });
    }
    const pkg = (config.packages || []).find(p => p.id === package_id);
    if (!pkg) {
      return res.status(404).json({ ok: false, success: false, error: 'PACKAGE_NOT_FOUND' });
    }
    if (!pkg.enabled) {
      return res.status(400).json({ ok: false, success: false, error: 'PACKAGE_DISABLED' });
    }

    const price = pkg.price_coins || 0;
    if ((user.coins || 0) < price) {
      console.log(`[pkg-buy] INSUFFICIENT_COINS uid=${user.id} balance=${user.coins || 0} need=${price}`);
      return res.status(402).json({
        ok: false,
        success: false,
        error: 'INSUFFICIENT_COINS',
        message: 'Không đủ xu để mua gói',
        coins_need: price,
        coins_balance: user.coins || 0,
      });
    }

    user.coins = (user.coins || 0) - price;

    const now = Date.now();
    const durationMs = (parseInt(pkg.duration_days, 10) || 1) * 24 * 60 * 60 * 1000;
    const currentExpiry = (typeof user.premiumExpiry === 'number' && user.premiumExpiry > 0) ? user.premiumExpiry : 0;
    const base = Math.max(now, currentExpiry);
    user.premium = true;
    user.premiumExpiry = base + durationMs;

    saveJSON(FILES.users, users);

    console.log(`[pkg-buy] OK uid=${user.id} pkg=${pkg.id} spent=${price} remaining=${user.coins}`);

    res.json({
      ok: true,
      success: true,
      package: {
        id: pkg.id,
        name: pkg.name,
        duration_days: pkg.duration_days,
        price_coins: pkg.price_coins,
        badge: pkg.badge || null,
      },
      premium: {
        active: true,
        type: 'timed',
        expires_at: user.premiumExpiry,
        expires_in_seconds: Math.floor((user.premiumExpiry - now) / 1000),
      },
      coins: { balance: user.coins, spent: price },
      state: buildState(user),
      message: `Bạn đã mua ${pkg.name} thành công! Hạn sử dụng mới: ${formatDate(user.premiumExpiry)}.`,
    });
  });

  app.post('/api/app/bank/create', (req, res) => {
    const a = authApp(req);
    if (a.error) return res.status(401).json({ success: false, error: a.error });
    const user = a.user;
    const { amount, bank_id } = req.body || {};

    const amt = parseInt(amount, 10);
    if (!amt || amt < 1000) return res.status(400).json({ success: false, error: 'MIN_AMOUNT_1000' });
    if (amt > 100000000) return res.status(400).json({ success: false, error: 'AMOUNT_TOO_LARGE' });

    const coinValue = config.coinValueVND || 1000;
    const coins = Math.floor(amt / coinValue);
    if (coins < 1) return res.status(400).json({ success: false, error: 'AMOUNT_TOO_SMALL' });

    const bank = pickBank(bank_id);
    if (!bank) return res.status(503).json({ success: false, error: 'NO_BANK_AVAILABLE' });

    for (const p of payments) {
      if (p.user_id === user.id && p.status === 'pending') p.status = 'expired';
    }

    const ref = 'NAPTIEN' + crypto.randomBytes(4).toString('hex').toUpperCase();
    const expiresMin = config.paymentExpiryMin || 15;
    const payment = {
      id: crypto.randomBytes(8).toString('hex'),
      ref, user_id: user.id, device_id: user.device_id,
      bank_id: bank.id,
      amount: amt, coins,
      status: 'pending',
      qr_url: buildQrUrl(amt, ref, bank),
      createdAt: Date.now(),
      expiresAt: Date.now() + expiresMin * 60 * 1000,
      completedAt: null, tx_id: null,
    };
    payments.push(payment);
    saveJSON(FILES.payments, payments);

    res.json({
      success: true,
      ref,
      qr_url: payment.qr_url,
      amount: amt,
      coins_expected: coins,
      bank: {
        id: bank.id,
        bank_id: bank.bankId,
        account_no: bank.accountNo,
        account_name: bank.accountName,
      },
      expires_in_seconds: expiresMin * 60,
      expires_at: payment.expiresAt,
      status: 'pending',
      poll_hint: {
        endpoint: `/api/app/bank/check/${ref}`,
        interval_seconds: 4,
        max_attempts: Math.floor(expiresMin * 60 / 4),
      },
    });
  });

  app.get('/api/app/bank/check/:ref', async (req, res) => {
    const { ref } = req.params;
    const a = authApp(req);
    if (a.error) return res.status(401).json({ success: false, error: a.error });
    const user = a.user;

    let payment = payments.find(p => p.ref === ref);
    if (!payment) return res.status(404).json({ success: false, error: 'PAYMENT_NOT_FOUND' });
    if (payment.user_id !== user.id) return res.status(403).json({ success: false, error: 'FORBIDDEN' });

    const wasPending = payment.status === 'pending';
    let coinsAdded = 0;

    if (wasPending) {
      if (payment.expiresAt < Date.now()) {
        payment.status = 'expired';
        saveJSON(FILES.payments, payments);
      } else {
        try {
          const bank = config.banks.find(b => b.id === payment.bank_id);
          if (bank) {
            const txs = await fetchSepayTransactions(30, bank);
            for (const tx of txs) {
              const content = txContent(tx);
              if (parseRef(content) === ref) {
                const amt = txAmountIn(tx);
                if (amt > 0) {
                  const txId = String(tx.id || '');
                  if (txId) seenTxIds.add(bank.id + ':' + txId);
                  const fresh = payments.find(p => p.ref === ref);
                  const beforeStatus = fresh ? fresh.status : 'pending';
                  await processTx({ amount: amt, description: content, tx_id: txId }, 'app-check');
                  const after = payments.find(p => p.ref === ref);
                  if (after && beforeStatus === 'pending' && after.status === 'completed') {
                    coinsAdded = after.coins;
                    payment = after;
                  }
                  break;
                }
              }
            }
            if (!coinsAdded) {
              const fresh = payments.find(p => p.ref === ref);
              if (fresh) payment = fresh;
            }
          }
        } catch (e) {}
      }
    }

    const freshUser = findUserById(user.id);
    res.json({
      success: true,
      ref,
      status: payment.status,
      coins_added: coinsAdded,
      coins_total_expected: payment.coins,
      amount: payment.amount,
      received_at: payment.completedAt,
      balance_now: freshUser ? freshUser.coins : user.coins,
      message: payment.status === 'completed'
        ? `Đã nhận ${amtFmt(payment.amount)} → +${payment.coins} xu`
        : payment.status === 'expired'
          ? 'QR đã hết hạn'
          : 'Chưa nhận được thanh toán',
    });
  });

  app.post('/api/app/card/submit', async (req, res) => {
    const a = authApp(req);
    if (a.error) return res.status(401).json({ success: false, error: a.error });
    if (!config.nappay.enabled) return res.status(503).json({ success: false, error: 'CARD_DISABLED' });
    const user = a.user;
    const { telco, amount, serial, code } = req.body || {};

    const telcoCode = String(telco || '').toUpperCase().trim();
    const telcoCfg = (config.nappay.telcos || []).find(t => t.code === telcoCode && t.enabled);
    if (!telcoCfg) return res.status(400).json({ success: false, error: 'TELCO_NOT_SUPPORTED' });

    const amt = parseInt(amount, 10);
    if (!telcoCfg.values.includes(amt)) {
      return res.status(400).json({ success: false, error: 'INVALID_AMOUNT', allowed: telcoCfg.values });
    }

    const serialClean = String(serial || '').trim();
    const codeClean = String(code || '').trim();
    if (!serialClean || !codeClean) return res.status(400).json({ success: false, error: 'MISSING_SERIAL_OR_CODE' });
    if (serialClean.length < 8 || serialClean.length > 32) return res.status(400).json({ success: false, error: 'INVALID_SERIAL' });
    if (codeClean.length < 8 || codeClean.length > 32) return res.status(400).json({ success: false, error: 'INVALID_CODE' });
    if (!/^[0-9A-Za-z]+$/.test(serialClean)) return res.status(400).json({ success: false, error: 'INVALID_SERIAL_FORMAT' });
    if (!/^[0-9A-Za-z]+$/.test(codeClean)) return res.status(400).json({ success: false, error: 'INVALID_CODE_FORMAT' });

    const dup = cards.find(c =>
      c.user_id === user.id &&
      c.status === 'pending' &&
      c.serial === serialClean &&
      c.code === codeClean);
    if (dup) return res.status(409).json({ success: false, error: 'DUPLICATE_CARD' });

    const requestId = 'CARD_' + Date.now().toString(36).toUpperCase() + '_' + crypto.randomBytes(3).toString('hex').toUpperCase();
    const sign = nappayChargingSign(config.nappay.partnerKey, codeClean, config.nappay.partnerId, requestId, serialClean, telcoCode);

    const card = {
      id: crypto.randomBytes(8).toString('hex'),
      request_id: requestId,
      user_id: user.id,
      device_id: user.device_id,
      telco: telcoCode,
      telco_name: telcoCfg.name,
      amount: amt,
      serial: serialClean,
      code: codeClean,
      status: 'pending',
      nappay_status: 99,
      nappay_message: 'PENDING',
      trans_id: null,
      amount_received: 0,
      coins_credited: 0,
      createdAt: Date.now(),
      completedAt: null,
    };
    cards.push(card);
    saveJSON(FILES.cards, cards);

    const r = await nappayPost({
      command: 'charging',
      partner_id: config.nappay.partnerId,
      request_id: requestId,
      telco: telcoCode,
      amount: String(amt),
      serial: serialClean,
      code: codeClean,
      sign,
    });
    const d = r.data || {};

    card.nappay_status = d.status != null ? d.status : 100;
    card.nappay_message = d.message || '';
    card.trans_id = d.trans_id || null;

    let coinsAdded = 0;
    if (d.status === 1) {
      const received = parseInt(d.amount, 10) || amt;
      coinsAdded = nappayCreditUser(user, card, received);
    } else if (d.status === 2) {
      const received = parseInt(d.amount, 10) || 0;
      if (received > 0) coinsAdded = nappayCreditUser(user, card, received);
      else card.status = 'error';
    } else if (d.status === 3 || d.status === 4) {
      card.status = 'error';
      saveJSON(FILES.cards, cards);
    } else {
      saveJSON(FILES.cards, cards);
    }

    const freshUser = findUserById(user.id);
    res.json({
      success: true,
      request_id: requestId,
      status: card.status,
      nappay_status: card.nappay_status,
      message: card.nappay_message,
      telco: telcoCfg.name,
      amount: card.amount,
      amount_received: card.amount_received,
      coins_added: coinsAdded,
      coins_total_credited: card.coins_credited || 0,
      balance_now: freshUser ? freshUser.coins : user.coins,
      poll_hint: card.status === 'pending'
        ? { endpoint: `/api/app/card/check/${requestId}`, interval_seconds: 10, max_attempts: 180 }
        : null,
    });
  });

  app.get('/api/app/card/check/:request_id', async (req, res) => {
    const { request_id } = req.params;
    const a = authApp(req);
    if (a.error) return res.status(401).json({ success: false, error: a.error });
    const user = a.user;

    let card = cards.find(c => c.request_id === request_id);
    if (!card) return res.status(404).json({ success: false, error: 'CARD_NOT_FOUND' });
    if (card.user_id !== user.id) return res.status(403).json({ success: false, error: 'FORBIDDEN' });

    const wasPending = card.status === 'pending';
    let coinsAdded = 0;

    if (wasPending && config.nappay.enabled) {
      try {
        const sign = nappayCheckSign(config.nappay.partnerKey, config.nappay.partnerId, request_id);
        const r = await nappayPost({
          command: 'check',
          partner_id: config.nappay.partnerId,
          request_id,
          sign,
        });
        const d = r.data || {};
        if (d.status != null && d.status !== card.nappay_status) {
          card.nappay_status = d.status;
          card.nappay_message = d.message || card.nappay_message;
          card.trans_id = d.trans_id || card.trans_id;
          if (d.status === 1 || d.status === 2) {
            const received = parseInt(d.amount, 10) || 0;
            if (received > 0) coinsAdded = nappayCreditUser(user, card, received);
          } else if (d.status === 3 || d.status === 4) {
            card.status = 'error';
          }
          saveJSON(FILES.cards, cards);
          saveJSON(FILES.users, users);
        }
      } catch (e) {}
    }

    const freshUser = findUserById(user.id);
    res.json({
      success: true,
      request_id,
      status: card.status,
      nappay_status: card.nappay_status,
      message: card.nappay_message,
      telco: card.telco_name || card.telco,
      amount: card.amount,
      amount_received: card.amount_received,
      coins_added: coinsAdded,
      coins_total_credited: card.coins_credited || 0,
      balance_now: freshUser ? freshUser.coins : user.coins,
    });
  });

  app.get('/api/app/history', (req, res) => {
    const a = authApp(req);
    if (a.error) return res.status(401).json({ success: false, error: a.error });
    const user = a.user;

    const bankHistory = payments
      .filter(p => p.user_id === user.id)
      .sort((x, y) => y.createdAt - x.createdAt)
      .slice(0, 30)
      .map(p => ({
        type: 'bank',
        ref: p.ref,
        amount: p.amount,
        coins: p.coins,
        status: p.status,
        created_at: p.createdAt,
        completed_at: p.completedAt,
      }));

    const cardHistory = cards
      .filter(c => c.user_id === user.id)
      .sort((x, y) => y.createdAt - x.createdAt)
      .slice(0, 30)
      .map(c => ({
        type: 'card',
        request_id: c.request_id,
        telco: c.telco,
        telco_name: c.telco_name,
        amount: c.amount,
        amount_received: c.amount_received,
        coins_credited: c.coins_credited,
        status: c.status,
        nappay_message: c.nappay_message,
        created_at: c.createdAt,
        completed_at: c.completedAt,
      }));

    const merged = [...bankHistory, ...cardHistory]
      .sort((x, y) => (y.created_at || 0) - (x.created_at || 0))
      .slice(0, 50);

    res.json({ success: true, history: merged });
  });

  function startCardPolling() {
    setInterval(async () => {
      if (!config.nappay.enabled || !config.nappay.partnerId) return;
      const pending = cards.filter(c => c.status === 'pending');
      if (!pending.length) return;

      for (const card of pending) {
        if (Date.now() - card.createdAt > 30 * 60 * 1000) {
          card.status = 'error';
          card.nappay_message = 'TIMEOUT';
          saveJSON(FILES.cards, cards);
          continue;
        }
        try {
          const sign = nappayCheckSign(config.nappay.partnerKey, config.nappay.partnerId, card.request_id);
          const r = await nappayPost({
            command: 'check',
            partner_id: config.nappay.partnerId,
            request_id: card.request_id,
            sign,
          });
          const d = r.data || {};
          if (d.status != null && d.status !== card.nappay_status) {
            card.nappay_status = d.status;
            card.nappay_message = d.message || card.nappay_message;
            card.trans_id = d.trans_id || card.trans_id;
            const u = users.find(x => x.id === card.user_id);
            if (u && (d.status === 1 || d.status === 2)) {
              const received = parseInt(d.amount, 10) || 0;
              if (received > 0) nappayCreditUser(u, card, received);
            } else if (d.status === 3 || d.status === 4) {
              card.status = 'error';
            }
            saveJSON(FILES.cards, cards);
          }
        } catch (e) {}
      }
    }, 20000);
  }

  setTimeout(() => startCardPolling(), 3000);

  console.log('[AppAPI] Mounted: /api/app/login, /api/app/state, /api/app/check, /api/app/package/*, /api/app/bank/*, /api/app/card/*, /api/app/history');
}

module.exports = setupAppApi;
