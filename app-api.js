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

  function isoDate(ts) {
    if (!ts) return null;
    try { return new Date(ts).toISOString(); } catch (e) { return null; }
  }

  function formatDateVN(ts) {
    const d = new Date(ts);
    const dd = String(d.getDate()).padStart(2, '0');
    const mm = String(d.getMonth() + 1).padStart(2, '0');
    const yyyy = d.getFullYear();
    const HH = String(d.getHours()).padStart(2, '0');
    const MM = String(d.getMinutes()).padStart(2, '0');
    return `${dd}/${mm}/${yyyy} ${HH}:${MM}`;
  }

  function normalizeUsername(s) {
    return String(s || '').trim().toLowerCase();
  }

  function findUsernameConflict(wanted, excludeDeviceId) {
    const q = normalizeUsername(wanted);
    if (!q) return null;
    return users.find(u =>
      u.username &&
      normalizeUsername(u.username) === q &&
      u.device_id !== excludeDeviceId
    );
  }

  function ensureUniqueUsername(wanted, deviceId) {
    let base = String(wanted || '').trim();
    if (!base) base = `user_${String(deviceId).slice(0, 6)}`;
    if (base.length > 32) base = base.slice(0, 32);
    if (base.length < 3) base = `user_${String(deviceId).slice(0, 6)}`;
    if (!findUsernameConflict(base, deviceId)) return base;
    for (let i = 1; i <= 100; i++) {
      const candidate = `${base}_${i}`;
      if (!findUsernameConflict(candidate, deviceId)) return candidate;
    }
    return `${base}_${Date.now().toString(36)}`;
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
    const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '')
      || req.headers['x-token']
      || req.headers['x-auth-token']
      || req.query.token
      || (req.body && req.body.token);
    const deviceId = req.headers['x-device-id']
      || req.headers['x-device']
      || req.query.device_id
      || (req.body && req.body.device_id);
    if (!token || !deviceId) {
      return { error: 'MISSING_AUTH', message: 'Thiếu thông tin xác thực', status: 401 };
    }
    let decoded;
    try { decoded = verifyUserToken(token); }
    catch (e) {
      return { error: 'INVALID_TOKEN', message: 'Token không hợp lệ', status: 401 };
    }
    if (decoded.device_id !== deviceId) {
      return { error: 'DEVICE_MISMATCH', message: 'Thiết bị không hợp lệ', status: 401 };
    }
    const user = findUserByDevice(deviceId);
    if (!user) {
      return { error: 'USER_NOT_FOUND', message: 'Tài khoản không tồn tại', status: 401 };
    }
    if (user.revoked) {
      return { error: 'ACCOUNT_REVOKED', message: 'Tài khoản đã bị khóa', status: 403 };
    }
    if ((decoded.tv || 0) !== (user.tokenVersion || 0)) {
      return { error: 'TOKEN_REVOKED', message: 'Phiên đăng nhập đã hết hạn', status: 401 };
    }
    return { user, token, decoded };
  }

  function sendAuthError(res, a) {
    return res.status(a.status || 401).json({
      success: false,
      error: a.error,
      message: a.message,
    });
  }

  function buildPremiumObj(user) {
    const active = isPremiumActive(user);
    const expiry = user.premiumExpiry || null;
    const now = Date.now();
    return {
      active,
      type: active ? (expiry ? 'timed' : 'lifetime') : null,
      expires_at: expiry ? isoDate(expiry) : null,
      expires_at_ms: expiry || null,
      expires_in_seconds: expiry ? Math.max(0, Math.floor((expiry - now) / 1000)) : 0,
    };
  }

  function buildState(user) {
    const now = Date.now();
    const premium = isPremiumActive(user);
    const premiumExpiry = user.premiumExpiry || null;
    const coinValue = config.coinValueVND || 1000;
    const coinPerReq = premium ? 0 : (config.coinPerRequest || 0);
    const canUseApi = premium && !user.revoked;

    let blockedReason = null;
    if (user.revoked) blockedReason = 'ACCOUNT_REVOKED';
    else if (!premium) blockedReason = 'PREMIUM_REQUIRED';

    const flat = {
      user: {
        id: user.id,
        device_id: user.device_id,
        username: user.username,
        created_at: user.createdAt,
        last_login: user.lastLogin,
        revoked: !!user.revoked,
      },
      premium: buildPremiumObj(user),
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

    return { flat, nested: { ...flat, time: now } };
  }

  app.post('/api/app/login', (req, res) => {
    try {
      const { device_id, username } = req.body || {};
      if (!device_id) return res.status(400).json({ success: false, error: 'DEVICE_ID_REQUIRED', message: 'Thiếu device_id' });
      if (typeof device_id !== 'string' || device_id.length < 4 || device_id.length > 128) {
        return res.status(400).json({ success: false, error: 'INVALID_DEVICE_ID', message: 'device_id không hợp lệ (4-128 ký tự)' });
      }

      let user = findUserByDevice(device_id);
      if (!user && typeof username === 'string' && username.trim()) {
        const wanted = username.trim().toLowerCase();
        user = users.find(u => typeof u.username === 'string' && u.username.trim().toLowerCase() === wanted) || null;
        if (user) user.device_id = device_id;
      }
      let created = false;
      if (user && user.revoked) {
        return res.status(403).json({ success: false, error: 'ACCOUNT_REVOKED', message: 'Tài khoản đã bị khóa' });
      }

      if (!user) {
        const requested = typeof username === 'string' ? username.trim() : '';
        if (requested) {
          const conflict = findUsernameConflict(requested, device_id);
          if (conflict) {
            return res.status(409).json({
              success: false,
              error: 'USERNAME_TAKEN',
              message: 'Tên đăng nhập đã được sử dụng. Vui lòng chọn tên khác.',
              suggested: ensureUniqueUsername(requested, device_id),
            });
          }
        }
        const finalUsername = ensureUniqueUsername(requested, device_id);
        user = {
          id: crypto.randomBytes(8).toString('hex'),
          device_id,
          username: finalUsername,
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
        const requested = typeof username === 'string' ? username.trim() : '';
        if (requested && requested !== user.username) {
          const conflict = findUsernameConflict(requested, device_id);
          if (!conflict) {
            user.username = requested;
          }
        }
      }
      saveJSON(FILES.users, users);

      const token = signUserToken(user);
      const decoded = jwt.decode(token);
      const st = buildState(user);

      res.json({
        success: true,
        token,
        device_id,
        is_new_account: created,
        user: st.flat.user,
        premium: st.flat.premium,
        coins: st.flat.coins,
        features: st.flat.features,
        stats: st.flat.stats,
        server: st.flat.server,
        balance: st.flat.coins.balance,
        can_use_api: st.flat.features.can_use_api,
        state: st.nested,
        token_info: {
          issued_at: Date.now(),
          expires_at: decoded.exp * 1000,
          ttl_seconds: decoded.exp - Math.floor(Date.now() / 1000),
        },
      });
    } catch (e) {
      console.error('[app:login] error:', e);
      res.status(500).json({ success: false, error: 'INTERNAL_ERROR', message: 'Lỗi server' });
    }
  });

  app.get('/api/app/state', (req, res) => {
    try {
      const a = authApp(req);
      if (a.error) return sendAuthError(res, a);
      const st = buildState(a.user);
      res.json({
        success: true,
        user: st.flat.user,
        premium: st.flat.premium,
        coins: st.flat.coins,
        features: st.flat.features,
        stats: st.flat.stats,
        server: st.flat.server,
        balance: st.flat.coins.balance,
        can_use_api: st.flat.features.can_use_api,
        state: st.nested,
      });
    } catch (e) {
      console.error('[app:state] error:', e);
      res.status(500).json({ success: false, error: 'INTERNAL_ERROR', message: 'Lỗi server' });
    }
  });

  app.get('/api/app/check', (req, res) => {
    try {
      const a = authApp(req);
      if (a.error) return sendAuthError(res, a);
      const user = a.user;
      const premium = isPremiumActive(user);
      const coinPerReq = premium ? 0 : (config.coinPerRequest || 0);
      const canUseApi = premium && !user.revoked;

      let blockedReason = null;
      if (user.revoked) blockedReason = 'ACCOUNT_REVOKED';
      else if (!premium) blockedReason = 'PREMIUM_REQUIRED';

      res.json({
        success: true,
        can_use_api: canUseApi,
        blocked_reason: blockedReason,
        premium: buildPremiumObj(user),
        coins: {
          balance: user.coins || 0,
          coin_per_request: coinPerReq,
          max_requests: canUseApi && coinPerReq > 0 ? Math.floor((user.coins || 0) / coinPerReq) : 0,
        },
      });
    } catch (e) {
      console.error('[app:check] error:', e);
      res.status(500).json({ success: false, error: 'INTERNAL_ERROR', message: 'Lỗi server' });
    }
  });

  app.get('/api/app/package/list', (req, res) => {
    try {
      const a = authApp(req);
      if (a.error) return sendAuthError(res, a);
      const pkgs = (config.packages || []).map(p => ({
        id: p.id,
        name: p.name,
        duration_days: p.duration_days,
        price_coins: p.price_coins,
        badge: p.badge || null,
        enabled: p.enabled !== false,
      }));
      res.json({ success: true, packages: pkgs });
    } catch (e) {
      console.error('[app:package-list] error:', e);
      res.status(500).json({ success: false, error: 'INTERNAL_ERROR', message: 'Lỗi server' });
    }
  });

  app.post('/api/app/package/buy', (req, res) => {
    try {
      console.log(`[app:pkg-buy] req ip=${req.ip} pkg=${req.body?.package_id || '?'}`);
      const a = authApp(req);
      if (a.error) {
        console.log(`[app:pkg-buy] auth fail: ${a.error}`);
        return sendAuthError(res, a);
      }
      const user = a.user;
      const { package_id } = req.body || {};
      if (!package_id) {
        return res.status(400).json({ ok: false, success: false, error: 'PACKAGE_ID_REQUIRED', message: 'Thiếu mã gói' });
      }
      const pkg = (config.packages || []).find(p => p.id === package_id);
      if (!pkg) {
        return res.status(404).json({ ok: false, success: false, error: 'PACKAGE_NOT_FOUND', message: 'Gói không tồn tại' });
      }
      if (!pkg.enabled) {
        return res.status(400).json({ ok: false, success: false, error: 'PACKAGE_DISABLED', message: 'Gói đã tạm dừng' });
      }

      const price = pkg.price_coins || 0;
      if ((user.coins || 0) < price) {
        console.log(`[app:pkg-buy] INSUFFICIENT_COINS uid=${user.id} balance=${user.coins || 0} need=${price}`);
        return res.status(402).json({
          ok: false,
          success: false,
          error: 'INSUFFICIENT_COINS',
          message: 'Không đủ xu',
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

      console.log(`[app:pkg-buy] OK uid=${user.id} pkg=${pkg.id} spent=${price} remaining=${user.coins} expires=${user.premiumExpiry}`);

      const st = buildState(user);
      const expiresVN = formatDateVN(user.premiumExpiry);

      res.json({
        ok: true,
        success: true,
        message: `Bạn đã mua ${pkg.name} thành công! Hạn sử dụng mới: ${expiresVN}.`,
        package: {
          id: pkg.id,
          name: pkg.name,
          duration_days: pkg.duration_days,
          price_coins: pkg.price_coins,
          badge: pkg.badge || null,
        },
        coins_balance: user.coins,
        coins: { balance: user.coins, spent: price },
        premium: st.flat.premium,
        user: st.flat.user,
        features: st.flat.features,
        balance: user.coins,
        can_use_api: st.flat.features.can_use_api,
        state: st.nested,
      });
    } catch (e) {
      console.error('[app:pkg-buy] error:', e);
      res.status(500).json({ ok: false, success: false, error: 'INTERNAL_ERROR', message: 'Lỗi server' });
    }
  });

  app.post('/api/app/bank/create', (req, res) => {
    try {
      console.log(`[app:bank-create] req ip=${req.ip} amount=${req.body?.amount}`);
      const a = authApp(req);
      if (a.error) return sendAuthError(res, a);
      const user = a.user;
      const { amount, bank_id } = req.body || {};

      if (amount === null || amount === undefined || amount === '') {
        return res.status(400).json({ success: false, error: 'INVALID_AMOUNT', message: 'Thiếu số tiền' });
      }
      const amtStr = String(amount).trim();
      if (!/^\d+$/.test(amtStr)) {
        return res.status(400).json({ success: false, error: 'INVALID_AMOUNT', message: 'Số tiền phải từ 1.000 đến 100.000.000 VND' });
      }
      const amt = parseInt(amtStr, 10);
      if (amt < 1000 || amt > 100000000) {
        return res.status(400).json({ success: false, error: 'INVALID_AMOUNT', message: 'Số tiền phải từ 1.000 đến 100.000.000 VND' });
      }

      const coinValue = config.coinValueVND || 1000;
      const coins = Math.floor(amt / coinValue);
      if (coins < 1) {
        return res.status(400).json({ success: false, error: 'INVALID_AMOUNT', message: 'Số tiền quá nhỏ' });
      }

      const bank = pickBank(bank_id);
      if (!bank) {
        return res.status(503).json({ success: false, error: 'NO_BANK_AVAILABLE', message: 'Chưa có bank khả dụng. Vào Admin cấu hình và nhập lại token SePay.' });
      }

      if (!bank.accountNo || !String(bank.accountNo).replace(/\s/g, '')) {
        return res.status(503).json({ success: false, error: 'BANK_ACCOUNT_MISSING', message: 'Cấu hình ngân hàng thiếu số tài khoản' });
      }
      if (!bank.bankId) {
        return res.status(503).json({ success: false, error: 'BANK_ID_MISSING', message: 'Cấu hình ngân hàng thiếu mã ngân hàng' });
      }

      for (const p of payments) {
        if (p.user_id === user.id && p.status === 'pending') p.status = 'expired';
      }

      const ref = 'NAP_' + crypto.randomBytes(6).toString('hex').toUpperCase();
      const expiresMin = config.paymentExpiryMin || 15;
      let qr_url;
      try {
        qr_url = buildQrUrl(amt, ref, bank);
      } catch (err) {
        return res.status(503).json({ success: false, error: 'BANK_CONFIG_INVALID', message: err.message });
      }

      const payment = {
        id: crypto.randomBytes(8).toString('hex'),
        ref, user_id: user.id, device_id: user.device_id,
        bank_id: bank.id,
        amount: amt, coins,
        status: 'pending',
        qr_url,
        createdAt: Date.now(),
        expiresAt: Date.now() + expiresMin * 60 * 1000,
        completedAt: null, tx_id: null,
      };
      payments.push(payment);
      saveJSON(FILES.payments, payments);

      console.log(`[app:bank-create] OK ref=${ref} amt=${amt} coins=${coins} bank=${bank.bankId} acc=${String(bank.accountNo).slice(0,4)}***`);

      res.json({
        success: true,
        ref,
        amount: amt,
        status: 'pending',
        coins_expected: coins,
        bank: {
          id: bank.id,
          bank_id: bank.bankId,
          bank_name: bank.bankId,
          name: bank.bankId,
          account_no: bank.accountNo,
          account_number: bank.accountNo,
          account_name: bank.accountName,
        },
        qr_url: qr_url,
        expires_at: payment.expiresAt,
        expires_in_seconds: expiresMin * 60,
        message: 'Đã tạo đơn nạp',
        poll_hint: {
          endpoint: `/api/app/bank/check/${ref}`,
          interval_seconds: 4,
          max_attempts: Math.floor(expiresMin * 60 / 4),
        },
        data: { ref, amount: amt, status: 'pending' },
        payment: {
          ref, amount: amt, coins,
          qr_url,
          expires_at: payment.expiresAt,
          expires_in_seconds: expiresMin * 60,
          status: 'pending',
        },
      });
    } catch (e) {
      console.error('[app:bank-create] error:', e);
      res.status(500).json({ success: false, error: 'INTERNAL_ERROR', message: 'Lỗi server' });
    }
  });

  app.get('/api/app/bank/check/:ref', async (req, res) => {
    try {
      const { ref } = req.params;
      const a = authApp(req);
      if (a.error) return sendAuthError(res, a);
      const user = a.user;

      const safeRef = String(ref || '').replace(/[^A-Za-z0-9_]/g, '').toUpperCase();
      if (!safeRef) {
        return res.status(404).json({ success: false, error: 'ORDER_NOT_FOUND', message: 'Không tìm thấy đơn nạp' });
      }

      let payment = payments.find(p => p.ref === safeRef || p.ref === ref);
      if (!payment) {
        return res.status(404).json({ success: false, error: 'ORDER_NOT_FOUND', message: 'Không tìm thấy đơn nạp' });
      }
      if (payment.user_id !== user.id) {
        return res.status(403).json({ success: false, error: 'FORBIDDEN', message: 'Đơn hàng không thuộc về bạn' });
      }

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
                if (parseRef(content) === payment.ref) {
                  const amt = txAmountIn(tx);
                  if (amt > 0) {
                    const txId = String(tx.id || '');
                    if (txId) seenTxIds.add(bank.id + ':' + txId);
                    const fresh = payments.find(p => p.ref === payment.ref);
                    const beforeStatus = fresh ? fresh.status : 'pending';
                    await processTx({ amount: amt, description: content, tx_id: txId }, 'app-check');
                    const after = payments.find(p => p.ref === payment.ref);
                    if (after && beforeStatus === 'pending' && after.status === 'completed') {
                      coinsAdded = after.coins;
                      payment = after;
                    }
                    break;
                  }
                }
              }
              if (!coinsAdded) {
                const fresh = payments.find(p => p.ref === payment.ref);
                if (fresh) payment = fresh;
              }
            }
          } catch (e) {}
        }
      }

      const freshUser = findUserById(user.id);
      const isCompleted = payment.status === 'completed' || payment.status === 'success' || payment.status === 'paid';

      res.json({
        success: true,
        ref: payment.ref,
        status: payment.status,
        credited_coins: isCompleted ? (payment.coins || 0) : 0,
        coins_added: isCompleted ? (payment.coins || 0) : 0,
        coins_total_expected: payment.coins || 0,
        amount: payment.amount,
        received_at: payment.completedAt || null,
        balance_now: freshUser ? freshUser.coins : user.coins,
        poll_hint: payment.status === 'pending' ? { interval_seconds: 10 } : null,
        message: isCompleted
          ? `Đã nhận ${amtFmt(payment.amount)} → +${payment.coins} xu`
          : payment.status === 'expired'
            ? 'QR đã hết hạn'
            : 'Chưa nhận được thanh toán',
      });
    } catch (e) {
      console.error('[app:bank-check] error:', e);
      res.status(500).json({ success: false, error: 'INTERNAL_ERROR', message: 'Lỗi server' });
    }
  });

  app.post('/api/app/card/submit', async (req, res) => {
    try {
      const a = authApp(req);
      if (a.error) return sendAuthError(res, a);
      if (!config.nappay.enabled) {
        return res.status(503).json({ success: false, error: 'CARD_DISABLED', message: 'Chức năng thẻ cào chưa bật' });
      }
      const user = a.user;
      const { telco, amount, serial, code } = req.body || {};

      const telcoCode = String(telco || '').toUpperCase().trim();
      const telcoCfg = (config.nappay.telcos || []).find(t => t.code === telcoCode && t.enabled);
      if (!telcoCfg) return res.status(400).json({ success: false, error: 'TELCO_NOT_SUPPORTED', message: 'Nhà mạng không hỗ trợ' });

      const amt = parseInt(amount, 10);
      if (!telcoCfg.values.includes(amt)) {
        return res.status(400).json({ success: false, error: 'INVALID_AMOUNT', message: 'Mệnh giá không hợp lệ', allowed: telcoCfg.values });
      }

      const serialClean = String(serial || '').trim();
      const codeClean = String(code || '').trim();
      if (!serialClean || !codeClean) return res.status(400).json({ success: false, error: 'MISSING_SERIAL_OR_CODE', message: 'Thiếu serial hoặc mã thẻ' });
      if (serialClean.length < 8 || serialClean.length > 32) return res.status(400).json({ success: false, error: 'INVALID_SERIAL', message: 'Serial 8-32 ký tự' });
      if (codeClean.length < 8 || codeClean.length > 32) return res.status(400).json({ success: false, error: 'INVALID_CODE', message: 'Code 8-32 ký tự' });
      if (!/^[0-9A-Za-z]+$/.test(serialClean)) return res.status(400).json({ success: false, error: 'INVALID_SERIAL_FORMAT', message: 'Serial chỉ chữ và số' });
      if (!/^[0-9A-Za-z]+$/.test(codeClean)) return res.status(400).json({ success: false, error: 'INVALID_CODE_FORMAT', message: 'Code chỉ chữ và số' });

      const dup = cards.find(c =>
        c.user_id === user.id &&
        c.status === 'pending' &&
        c.serial === serialClean &&
        c.code === codeClean);
      if (dup) return res.status(409).json({ success: false, error: 'DUPLICATE_CARD', message: 'Thẻ này đang chờ xử lý' });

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
        credited_coins: card.coins_credited || 0,
        coins_total_credited: card.coins_credited || 0,
        balance_now: freshUser ? freshUser.coins : user.coins,
        poll_hint: card.status === 'pending'
          ? { endpoint: `/api/app/card/check/${requestId}`, interval_seconds: 10, max_attempts: 180 }
          : null,
      });
    } catch (e) {
      console.error('[app:card-submit] error:', e);
      res.status(500).json({ success: false, error: 'INTERNAL_ERROR', message: 'Lỗi server' });
    }
  });

  app.get('/api/app/card/check/:request_id', async (req, res) => {
    try {
      const { request_id } = req.params;
      const a = authApp(req);
      if (a.error) return sendAuthError(res, a);
      const user = a.user;

      let card = cards.find(c => c.request_id === request_id);
      if (!card) return res.status(404).json({ success: false, error: 'CARD_NOT_FOUND', message: 'Không tìm thấy thẻ' });
      if (card.user_id !== user.id) return res.status(403).json({ success: false, error: 'FORBIDDEN', message: 'Thẻ không thuộc về bạn' });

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
        credited_coins: card.coins_credited || 0,
        coins_total_credited: card.coins_credited || 0,
        balance_now: freshUser ? freshUser.coins : user.coins,
      });
    } catch (e) {
      console.error('[app:card-check] error:', e);
      res.status(500).json({ success: false, error: 'INTERNAL_ERROR', message: 'Lỗi server' });
    }
  });

  app.get('/api/app/history', (req, res) => {
    try {
      const a = authApp(req);
      if (a.error) return sendAuthError(res, a);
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
    } catch (e) {
      console.error('[app:history] error:', e);
      res.status(500).json({ success: false, error: 'INTERNAL_ERROR', message: 'Lỗi server' });
    }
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

  console.log('[AppAPI] Mounted: /api/app/login, /api/app/state, /api/app/check, /api/app/package/list, /api/app/package/buy, /api/app/bank/create, /api/app/bank/check/:ref, /api/app/card/submit, /api/app/card/check/:id, /api/app/history');
}

module.exports = setupAppApi;
