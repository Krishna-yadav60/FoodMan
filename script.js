// FoodMan Restaurant Website - Secure SPA Router, Payment Gateway & Owner/Developer Admin Client
document.addEventListener('DOMContentLoaded', () => {
    // --- Escape helper to prevent XSS in dynamic HTML ---
    function escapeHtml(value) {
        return String(value ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    const isRunningOnBackend = window.location.protocol.startsWith('http') &&
        (window.location.port === '4000');
    const API_BASE = isRunningOnBackend
        ? ''
        : (window.location.hostname === 'localhost' ? 'http://localhost:4000' : 'http://127.0.0.1:4000');

    async function apiRequest(url, options = {}) {
        const targetUrl = url.startsWith('/') ? `${API_BASE}${url}` : url;
        const credsMode = !API_BASE
            ? 'same-origin'
            : (window.location.protocol.startsWith('http') ? 'include' : 'omit');

        let res;
        try {
            res = await fetch(targetUrl, {
                credentials: credsMode,
                headers: {
                    'Content-Type': 'application/json',
                    ...(options.headers || {})
                },
                ...options
            });
        } catch (netErr) {
            throw new Error('Server is offline. Start it with "npm start" or open http://localhost:4000.');
        }

        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
            const err = new Error(data.error || `Request failed (${res.status})`);
            err.status = res.status;
            throw err;
        }
        return data;
    }

    // --- Public Client State (ZERO secrets, ZERO other customers' orders) ---
    let menuItems = [];
    let publicPricing = {
        currency: 'USD',
        currencySymbol: '$',
        deliveryFee: 2.99,
        freeDeliveryThreshold: 30,
        taxRatePercent: 0,
        paymentMethods: { card: true, upi: true, cod: true },
        gatewayMode: 'sandbox'
    };
    let publicStoreOffer = { enabled: false };
    let appliedCouponCode = '';
    let latestServerQuote = null;
    let activePaymentSession = null;
    let currentStaffUser = { authenticated: false, role: null, username: null };

    let cart = [];
    try {
        const savedCart = localStorage.getItem('foodman_cart');
        if (savedCart) cart = JSON.parse(savedCart);
    } catch {
        cart = [];
    }

    // --- DOM Elements ---
    const menuBtn = document.getElementById('menu-btn');
    const navLinks = document.getElementById('nav-links');
    const cartToggleBtn = document.getElementById('cart-toggle-btn');
    const cartSidebar = document.getElementById('cart-sidebar');
    const cartOverlay = document.getElementById('cart-overlay');
    const closeCartBtn = document.getElementById('close-cart-btn');
    const cartItemsContainer = document.getElementById('cart-items');
    const cartBadge = document.getElementById('cart-badge');
    const cartSubtotalEl = document.getElementById('cart-subtotal');
    const storeOfferRow = document.getElementById('store-offer-row');
    const storeOfferLabelEl = document.getElementById('store-offer-label');
    const cartStoreDiscountEl = document.getElementById('cart-store-discount');
    const cartDiscountEl = document.getElementById('cart-discount');
    const cartDeliveryEl = document.getElementById('cart-delivery');
    const taxRow = document.getElementById('tax-row');
    const taxLabelEl = document.getElementById('tax-label');
    const cartTaxEl = document.getElementById('cart-tax');
    const cartTotalEl = document.getElementById('cart-total');
    const discountRow = document.getElementById('discount-row');
    const couponInput = document.getElementById('coupon-input');
    const applyCouponBtn = document.getElementById('apply-coupon-btn');
    const checkoutBtn = document.getElementById('checkout-btn');
    const checkoutModal = document.getElementById('checkout-modal');
    const closeCheckoutBtn = document.getElementById('close-checkout-btn');
    const checkoutForm = document.getElementById('checkout-form');
    const paymentModeSelect = document.getElementById('paymentMode');
    const orderTypeSelect = document.getElementById('orderType');
    const checkoutSubmitBtn = document.getElementById('checkout-submit-btn');

    // Payment Gateway Modal Elements
    const paymentGatewayModal = document.getElementById('payment-gateway-modal');
    const closeGatewayBtn = document.getElementById('close-gateway-btn');
    const paymentGatewayForm = document.getElementById('payment-gateway-form');
    const gwSessionMeta = document.getElementById('gw-session-meta');
    const gwAmountDisplay = document.getElementById('gw-amount-display');
    const gwModeBadge = document.getElementById('gw-mode-badge');
    const gwCardFields = document.getElementById('gw-card-fields');
    const gwUpiFields = document.getElementById('gw-upi-fields');
    const gwSandboxHelper = document.getElementById('gw-sandbox-helper');
    const fillTestCardBtn = document.getElementById('fill-test-card-btn');
    const gwCardHolder = document.getElementById('gwCardHolder');
    const gwCardNumber = document.getElementById('gwCardNumber');
    const gwCardExpiry = document.getElementById('gwCardExpiry');
    const gwCardCvv = document.getElementById('gwCardCvv');
    const gwUpiId = document.getElementById('gwUpiId');
    const gwQrConfirmed = document.getElementById('gwQrConfirmed');
    const gwQrVisual = document.getElementById('gw-qr-visual');
    const gwPaySubmitBtn = document.getElementById('gw-pay-submit-btn');

    // Track Private Order Modal Elements
    const trackOrderNavBtn = document.getElementById('track-order-nav-btn');
    const trackOrderModal = document.getElementById('track-order-modal');
    const closeTrackBtn = document.getElementById('close-track-btn');
    const trackOrderForm = document.getElementById('track-order-form');
    const trackClientNameInput = document.getElementById('trackClientName');
    const trackOrderIdInput = document.getElementById('trackOrderId');
    const trackOrderResult = document.getElementById('track-order-result');

    // Success Modal & Other Forms
    const orderSuccessModal = document.getElementById('order-success-modal');
    const closeSuccessBtn = document.getElementById('close-success-btn');
    const reservationForm = document.getElementById('reservation-form');
    const contactForm = document.getElementById('contact-form');
    const menuGrid = document.getElementById('menu-grid');
    const storeOfferBanner = document.getElementById('store-offer-banner');
    const menuSearchInput = document.getElementById('menu-search');
    const menuFilterBtns = document.querySelectorAll('.filter-btn');
    const dietFilterBtns = document.querySelectorAll('.diet-btn');
    const backToTopBtn = document.getElementById('back-to-top');
    const toastContainer = document.getElementById('toast-container');

    // Admin & Developer Portal Elements
    const adminLoginView = document.getElementById('admin-login-view');
    const adminDashboardView = document.getElementById('admin-dashboard-view');
    const adminLoginForm = document.getElementById('admin-login-form');
    const adminLogoutBtn = document.getElementById('admin-logout-btn');
    const adminRefreshBtn = document.getElementById('admin-refresh-btn');
    const tabBtnDeveloper = document.getElementById('tab-btn-developer');

    // =========================================================================
    // SPA Page Router
    // =========================================================================
    const validPages = ['home', 'special', 'menu', 'about', 'chef', 'client', 'reservation', 'contact', 'admin'];

    function navigateToPage(pageTarget, updateHistory = true) {
        const rawNoHash = pageTarget.replace(/^#/, '');
        const [pathPart, queryPart] = rawNoHash.split('?');
        const targetClean = (pathPart || '').toLowerCase() || 'home';
        const activePageId = validPages.includes(targetClean) ? targetClean : 'home';

        document.querySelectorAll('.page-view').forEach(p => p.classList.remove('active-page'));
        document.getElementById(`page-${activePageId}`)?.classList.add('active-page');

        document.querySelectorAll('.nav__links a').forEach(a => {
            a.classList.toggle('active', a.getAttribute('href') === `#${activePageId}`);
        });

        document.getElementById('admin-nav-btn')?.classList.toggle('active', activePageId === 'admin');

        if (navLinks) navLinks.classList.remove('open');
        if (menuBtn) menuBtn.innerHTML = '<i class="ri-menu-line"></i>';
        window.scrollTo({ top: 0, behavior: 'instant' });

        if (updateHistory) {
            window.location.hash = activePageId;
        }

        if (activePageId === 'admin') {
            if (queryPart) {
                const params = new URLSearchParams(queryPart);
                const tok = params.get('resetToken');
                const rRole = params.get('role');
                if (tok) {
                    openRecoveryPanel(tok, rRole);
                }
            }
            checkAdminSessionAndRender();
        }
    }

    document.addEventListener('click', (e) => {
        const anchor = e.target.closest('a[href^="#"]');
        if (!anchor) return;
        const href = anchor.getAttribute('href');
        if (!href || href === '#') return;
        const pageKey = href.replace(/^#/, '').toLowerCase();
        if (validPages.includes(pageKey)) {
            e.preventDefault();
            navigateToPage(pageKey, true);
        }
    });

    window.addEventListener('hashchange', () => {
        navigateToPage(window.location.hash || '#home', false);
    });

    // --- Mobile Menu & Back To Top ---
    if (menuBtn && navLinks) {
        menuBtn.addEventListener('click', () => {
            const isOpen = navLinks.classList.toggle('open');
            menuBtn.innerHTML = isOpen ? '<i class="ri-close-line"></i>' : '<i class="ri-menu-line"></i>';
        });
    }

    window.addEventListener('scroll', () => {
        backToTopBtn?.classList.toggle('visible', window.scrollY > 300);
    });

    backToTopBtn?.addEventListener('click', () => {
        window.scrollTo({ top: 0, behavior: 'instant' });
    });

    // --- Toast Notifications ---
    function showToast(message, type = 'success') {
        if (!toastContainer) return;
        const toast = document.createElement('div');
        toast.className = `toast toast--${type}`;
        const iconClass = type === 'success'
            ? 'ri-checkbox-circle-fill'
            : type === 'warning'
            ? 'ri-error-warning-fill'
            : 'ri-information-fill';

        toast.innerHTML = `<i class="${iconClass}"></i><span>${escapeHtml(message)}</span>`;
        toastContainer.appendChild(toast);
        requestAnimationFrame(() => toast.classList.add('show'));
        setTimeout(() => {
            toast.classList.remove('show');
            setTimeout(() => toast.remove(), 300);
        }, 3400);
    }

    // =========================================================================
    // Load Menu, Live Owner Pricing & Store Offer From Server
    // =========================================================================
    // Public read-only catalog fallback (ONLY non-sensitive public menu items for offline file:// preview)
    const FALLBACK_PUBLIC_MENU = [
        { id: 'm1', name: 'Paneer Tikka Angara', category: 'starters', diet: 'veg', spicy: true, price: 9.99, effectivePrice: 9.99, discountPercent: 0, available: true, rating: 5, reviews: 148, time: '18 min', calories: '340 kcal', image: 'paneer-tikka.jpg', badge: 'Tandoori Favorite', description: 'Smoked chunks of cottage cheese marinated in hung curd, Kashmiri chilies, and carom seeds, skewered with bell peppers and onions.' },
        { id: 'm2', name: 'Tandoori Chicken Tikka', category: 'starters', diet: 'non-veg', spicy: true, price: 11.50, effectivePrice: 11.50, discountPercent: 0, available: true, rating: 5, reviews: 182, time: '20 min', calories: '420 kcal', image: 'chicken-tikka.jpg', badge: 'Must Try', description: 'Juicy boneless chicken breast marinated in Greek yogurt and tandoori spices, char-grilled over live embers with mint chutney.' },
        { id: 'm3', name: 'Crispy Veg Spring Rolls', category: 'starters', diet: 'veg', spicy: false, price: 7.50, effectivePrice: 7.50, discountPercent: 0, available: true, rating: 4, reviews: 95, time: '15 min', calories: '280 kcal', image: 'spring-rolls.jpg', badge: 'Crunchy', description: 'Golden fried handmade thin pastry filled with stir-fried cabbage, carrots, scallions, and served with sweet chili dip.' },
        { id: 'm4', name: 'Shahi Hara Bhara Kabab', category: 'starters', diet: 'veg', spicy: false, price: 8.99, effectivePrice: 8.99, discountPercent: 0, available: true, rating: 5, reviews: 110, time: '16 min', calories: '310 kcal', image: 'hara-bhara-kabab.jpg', badge: 'Healthy & Crisp', description: 'Crispy golden spiced patties made from pureed spinach, fresh green peas, mashed potatoes, and grated paneer.' },
        { id: 'm5', name: 'Indo-Chinese Chilli Paneer', category: 'starters', diet: 'veg', spicy: true, price: 10.25, effectivePrice: 10.25, discountPercent: 0, available: true, rating: 5, reviews: 134, time: '18 min', calories: '390 kcal', image: 'chilli-paneer.jpg', badge: 'Street Style', description: 'Crispy batter-fried paneer cubes wok-tossed in a zesty soy-garlic chili glaze with colorful bell peppers and scallions.' },
        { id: 'm6', name: 'Fiery Chicken 65', category: 'starters', diet: 'non-veg', spicy: true, price: 10.99, effectivePrice: 10.99, discountPercent: 0, available: true, rating: 5, reviews: 165, time: '20 min', calories: '440 kcal', image: 'chicken-65.jpg', badge: 'Hot & Spicy', description: 'Deep-fried spiced chicken morsels tossed with fragrant curry leaves, roasted cumin, mustard seeds, and sliced green chilies.' },
        { id: 'm7', name: 'Chicken Masaledar', category: 'mains', diet: 'non-veg', spicy: true, price: 12.50, effectivePrice: 12.50, discountPercent: 0, available: true, rating: 5, reviews: 242, time: '25 min', calories: '450 kcal', image: 'chicken-masaledar.jpeg', badge: 'Chef Special', description: 'Tender juicy chicken slow-simmered in our signature fiery onion-tomato gravy with freshly roasted ground spices.' },
        { id: 'm8', name: 'Royal Malai Kofta', category: 'mains', diet: 'veg', spicy: false, price: 11.75, effectivePrice: 11.75, discountPercent: 0, available: true, rating: 5, reviews: 198, time: '25 min', calories: '480 kcal', image: 'malai-kofta.jpeg', badge: 'Royal Classic', description: 'Soft cottage cheese and potato dumplings simmered in a luxurious, creamy cashew and saffron-infused golden gravy.' },
        { id: 'm9', name: 'Murgh Makhani (Butter Chicken)', category: 'mains', diet: 'non-veg', spicy: false, price: 13.99, effectivePrice: 13.99, discountPercent: 0, available: true, rating: 5, reviews: 310, time: '25 min', calories: '560 kcal', image: 'butter-chicken.jpg', badge: 'Best Seller', description: 'Tandoor-roasted chicken shredded into a rich, silky butter and sun-ripened tomato sauce finished with fenugreek and cream.' },
        { id: 'm10', name: 'Dal Makhani Heritage', category: 'mains', diet: 'veg', spicy: false, price: 9.50, effectivePrice: 9.50, discountPercent: 0, available: true, rating: 5, reviews: 175, time: '20 min', calories: '390 kcal', image: 'dal-makhani.jpg', badge: 'Slow Cooked', description: 'Whole black lentils slow-cooked overnight over live charcoal, finished with churned butter and dairy cream.' },
        { id: 'm11', name: 'Paneer Butter Masala', category: 'mains', diet: 'veg', spicy: false, price: 11.50, effectivePrice: 11.50, discountPercent: 0, available: true, rating: 5, reviews: 215, time: '22 min', calories: '460 kcal', image: 'paneer-butter-masala.jpg', badge: 'Family Favorite', description: 'Succulent cubes of fresh cottage cheese bathed in a rich, buttery, spiced tomato-cream gravy with aromatic kasuri methi.' },
        { id: 'm12', name: 'Spicy Kadai Chicken', category: 'mains', diet: 'non-veg', spicy: true, price: 12.99, effectivePrice: 12.99, discountPercent: 0, available: true, rating: 5, reviews: 168, time: '25 min', calories: '480 kcal', image: 'kadai-chicken.jpg', badge: 'Fiery & Bold', description: 'Tender chicken braised in a traditional iron wok with coarsely crushed coriander, dried red chilies, bell peppers, and onion chunks.' },
        { id: 'm13', name: 'Fresh Palak Paneer', category: 'mains', diet: 'veg', spicy: false, price: 11.25, effectivePrice: 11.25, discountPercent: 0, available: true, rating: 5, reviews: 140, time: '20 min', calories: '370 kcal', image: 'palak-paneer.jpg', badge: 'Nutritious', description: 'Tender cottage cheese cubes simmered in a vibrant puree of garden-fresh spinach, garlic, ginger, and a light touch of cream.' },
        { id: 'm14', name: 'Kashmiri Mutton Rogan Josh', category: 'mains', diet: 'non-veg', spicy: true, price: 14.99, effectivePrice: 14.99, discountPercent: 0, available: true, rating: 5, reviews: 185, time: '30 min', calories: '590 kcal', image: 'mutton-rogan-josh.jpg', badge: 'House Specialty', description: 'Tender bone-in mutton slow-braised in an aromatic gravy scented with Kashmiri red chilies, fennel powder, and ratan jot.' },
        { id: 'm15', name: 'White Sauce Pasta', category: 'pasta', diet: 'veg', spicy: false, price: 11.75, effectivePrice: 11.75, discountPercent: 0, available: true, rating: 5, reviews: 188, time: '20 min', calories: '520 kcal', image: 'white-sauce-pasta.jpeg', badge: 'Cheesy Delight', description: 'Al dente penne smothered in velvety garlic-infused cheese cream sauce, tossed with bell peppers, sweet corn, and Italian herbs.' },
        { id: 'm16', name: 'Penne Arrabbiata', category: 'pasta', diet: 'veg', spicy: true, price: 10.50, effectivePrice: 10.50, discountPercent: 0, available: true, rating: 4, reviews: 112, time: '20 min', calories: '410 kcal', image: 'penne-arrabbiata.jpg', badge: 'Spicy Italian', description: 'Penne pasta tossed in a robust fiery tomato sauce with extra virgin olive oil, garlic, bird-eye chili flakes, and fresh basil.' },
        { id: 'm17', name: 'Artisan Margherita Pizza', category: 'pasta', diet: 'veg', spicy: false, price: 12.99, effectivePrice: 12.99, discountPercent: 0, available: true, rating: 5, reviews: 174, time: '22 min', calories: '620 kcal', image: 'margherita-pizza.jpg', badge: 'Stone Baked', description: 'Hand-stretched dough topped with crushed San Marzano tomato sauce, fresh buffalo mozzarella, virgin olive oil, and fresh basil.' },
        { id: 'm18', name: 'Smoked BBQ Chicken Pizza', category: 'pasta', diet: 'non-veg', spicy: false, price: 14.50, effectivePrice: 14.50, discountPercent: 0, available: true, rating: 5, reviews: 196, time: '25 min', calories: '710 kcal', image: 'bbq-chicken-pizza.jpg', badge: 'Crowd Favorite', description: 'Stone-baked crust loaded with hickory smoked grilled chicken, red onions, sweet corn, cilantro, and melted mozzarella blend.' },
        { id: 'm19', name: 'Creamy Garlic Fettuccine Alfredo', category: 'pasta', diet: 'veg', spicy: false, price: 12.25, effectivePrice: 12.25, discountPercent: 0, available: true, rating: 5, reviews: 128, time: '20 min', calories: '540 kcal', image: 'alfredo-pasta.jpg', badge: 'Creamy Classic', description: 'Tender fettuccine ribbons tossed in a decadent sauce of heavy cream, aged Parmesan Reggiano, roasted garlic, and chopped parsley.' },
        { id: 'm20', name: 'Royal Chicken Dum Biryani', category: 'breads', diet: 'non-veg', spicy: true, price: 13.50, effectivePrice: 13.50, discountPercent: 0, available: true, rating: 5, reviews: 295, time: '30 min', calories: '610 kcal', image: 'chicken-biryani.jpg', badge: 'Must Try', description: 'Long-grain aged Basmati rice and spiced meat sealed in a clay pot and slow-cooked with saffron, caramelized onions, and fresh mint.' },
        { id: 'm21', name: 'Hyderabadi Mutton Biryani', category: 'breads', diet: 'non-veg', spicy: true, price: 15.50, effectivePrice: 15.50, discountPercent: 0, available: true, rating: 5, reviews: 260, time: '35 min', calories: '690 kcal', image: 'mutton-biryani.jpg', badge: 'Royal Feast', description: 'Layers of fragrant saffron basmati rice and fall-off-the-bone spiced goat meat, sealed with dough and cooked in genuine dum style.' },
        { id: 'm22', name: 'Shahi Veg Dum Biryani', category: 'breads', diet: 'veg', spicy: true, price: 11.50, effectivePrice: 11.50, discountPercent: 0, available: true, rating: 5, reviews: 165, time: '25 min', calories: '490 kcal', image: 'veg-biryani.jpg', badge: 'Rich & Aromatic', description: 'Seasonal farm veggies, paneer cubes, and fragrant basmati layered with saffron milk, mint, and crispy golden brown onions.' },
        { id: 'm23', name: 'Garlic Butter Naan (2 pcs)', category: 'breads', diet: 'veg', spicy: false, price: 3.99, effectivePrice: 3.99, discountPercent: 0, available: true, rating: 5, reviews: 230, time: '10 min', calories: '260 kcal', image: 'garlic-naan.jpg', badge: 'Clay Oven', description: 'Soft leavened clay-oven flatbread topped with minced roasted garlic, fresh coriander leaves, and generous melted butter.' },
        { id: 'm24', name: 'Stuffed Cheese Naan (2 pcs)', category: 'breads', diet: 'veg', spicy: false, price: 4.99, effectivePrice: 4.99, discountPercent: 0, available: true, rating: 5, reviews: 172, time: '12 min', calories: '340 kcal', image: 'cheese-naan.jpg', badge: 'Molten Cheese', description: 'Warm clay-oven flatbread stuffed with a blend of melted mozzarella and sharp cheddar cheese, brushed with garlic herb butter.' },
        { id: 'm25', name: 'Flaky Tandoori Laccha Paratha', category: 'breads', diet: 'veg', spicy: false, price: 3.50, effectivePrice: 3.50, discountPercent: 0, available: true, rating: 5, reviews: 145, time: '10 min', calories: '280 kcal', image: 'laccha-paratha.jpg', badge: 'Crisp Layers', description: 'Multi-layered, spiral whole wheat flatbread roasted to crisp golden perfection in the clay tandoor and finished with pure ghee.' },
        { id: 'm26', name: 'Fragrant Ghee Jeera Rice', category: 'breads', diet: 'veg', spicy: false, price: 4.50, effectivePrice: 4.50, discountPercent: 0, available: true, rating: 5, reviews: 155, time: '12 min', calories: '240 kcal', image: 'jeera-rice.jpg', badge: 'Aromatic', description: 'Steamed aged basmati rice tempered with roasted royal cumin seeds, green cardamom, bay leaves, and pure desi ghee.' },
        { id: 'm27', name: 'Shahi Gulab Jamun with Rabri', category: 'desserts', diet: 'veg', spicy: false, price: 5.50, effectivePrice: 5.50, discountPercent: 0, available: true, rating: 5, reviews: 210, time: '10 min', calories: '320 kcal', image: 'gulab-jamun.jpg', badge: 'Sweet Tooth', description: 'Warm, golden syrup-soaked milk dumplings served atop chilled, thick cardamom and pistachio-infused condensed milk rabri.' },
        { id: 'm28', name: 'Royal Kesar Rasmalai (2 pcs)', category: 'desserts', diet: 'veg', spicy: false, price: 5.99, effectivePrice: 5.99, discountPercent: 0, available: true, rating: 5, reviews: 185, time: '10 min', calories: '290 kcal', image: 'rasmalai.jpg', badge: 'Saffron Infused', description: 'Delicate, spongy homemade cottage cheese discs soaked in sweetened, thickened milk delicately scented with saffron and cardamom.' },
        { id: 'm29', name: 'Sizzling Brownie with Ice Cream', category: 'desserts', diet: 'veg', spicy: false, price: 6.99, effectivePrice: 6.99, discountPercent: 0, available: true, rating: 5, reviews: 240, time: '12 min', calories: '460 kcal', image: 'brownie-sundae.jpg', badge: 'Sizzler', description: 'Warm fudge walnut brownie served on a smoking hot iron platter, crowned with vanilla ice cream and bubbling Belgian chocolate sauce.' },
        { id: 'm30', name: 'Royal Almond & Saffron Kheer', category: 'desserts', diet: 'veg', spicy: false, price: 4.99, effectivePrice: 4.99, discountPercent: 0, available: true, rating: 5, reviews: 130, time: '10 min', calories: '270 kcal', image: 'kesar-kheer.jpg', badge: 'Traditional', description: 'Slow-simmered basmati rice pudding prepared with full-fat milk, Kashmiri saffron, crushed green cardamom, and slivered almonds.' },
        { id: 'm31', name: 'Royal Alphonso Mango Lassi', category: 'drinks', diet: 'veg', spicy: false, price: 4.25, effectivePrice: 4.25, discountPercent: 0, available: true, rating: 5, reviews: 220, time: '5 min', calories: '240 kcal', image: 'mango-lassi.jpg', badge: 'Chilled & Fresh', description: 'Thick, creamy churned fresh yogurt blended with sweet Alphonso mango pulp, a hint of cardamom, and crushed pistachios.' },
        { id: 'm32', name: 'Authentic Kulhad Masala Chai', category: 'drinks', diet: 'veg', spicy: false, price: 3.25, effectivePrice: 3.25, discountPercent: 0, available: true, rating: 5, reviews: 195, time: '8 min', calories: '110 kcal', image: 'masala-chai.jpg', badge: 'Clay Cup Brew', description: 'Traditional Assam CTC tea slow-boiled with whole crushed ginger, green cardamom, cloves, and served steaming in an earthen clay cup.' },
        { id: 'm33', name: 'Sparkling Virgin Mint Mojito', category: 'drinks', diet: 'veg', spicy: false, price: 4.50, effectivePrice: 4.50, discountPercent: 0, available: true, rating: 5, reviews: 160, time: '5 min', calories: '140 kcal', image: 'mint-mojito.jpg', badge: 'Refreshing', description: 'Muddled fresh garden mint leaves and lime wedges topped with chilled sparkling soda, sugar syrup, and crushed ice.' },
        { id: 'm34', name: 'Cafe Cold Coffee with Ice Cream', category: 'drinks', diet: 'veg', spicy: false, price: 4.99, effectivePrice: 4.99, discountPercent: 0, available: true, rating: 5, reviews: 190, time: '6 min', calories: '260 kcal', image: 'cold-coffee.jpg', badge: 'Thick & Creamy', description: 'Thick blended espresso coffee shaken with cold dairy milk, vanilla ice cream scoop, and decorated with chocolate drizzle.' }
    ];

    let serverOnline = true;

    async function loadPublicCatalog() {
        try {
            const data = await apiRequest('/api/menu');
            serverOnline = true;
            menuItems = data.items || [];
            publicPricing = data.pricing || publicPricing;
            publicStoreOffer = data.storeOffer || { enabled: false };

            // Sync cart prices with authoritative server prices
            const map = new Map(menuItems.map(m => [m.id, m]));
            cart = cart.filter(ci => {
                const live = map.get(ci.id);
                if (!live || !live.available) return false;
                ci.name = live.name;
                ci.price = live.effectivePrice;
                ci.image = live.image;
                return true;
            });
            saveCart();

            renderStoreOfferBanner();
            syncSpecialsPrices();
            syncPaymentModeOptions();
            renderMenu();
            await refreshCartAndQuote();
        } catch (err) {
            serverOnline = false;
            menuItems = FALLBACK_PUBLIC_MENU;
            if (storeOfferBanner) storeOfferBanner.style.display = 'none';
            syncSpecialsPrices();
            syncPaymentModeOptions();
            renderMenu();
            await refreshCartAndQuote();
        }
    }

    function renderStoreOfferBanner() {
        if (!storeOfferBanner) return;
        if (!publicStoreOffer?.enabled || !publicStoreOffer.value) {
            storeOfferBanner.style.display = 'none';
            return;
        }
        const sym = publicPricing.currencySymbol || '$';
        const valText = publicStoreOffer.type === 'flat'
            ? `${sym}${Number(publicStoreOffer.value).toFixed(2)} OFF`
            : `${Number(publicStoreOffer.value)}% OFF`;

        storeOfferBanner.style.display = 'flex';
        storeOfferBanner.innerHTML = `
            <div>
                <strong><i class="ri-sparkling-fill"></i> ${escapeHtml(publicStoreOffer.label || 'Owner Special Offer')}:</strong>
                Enjoy <strong>${escapeHtml(valText)}</strong> automatically applied at checkout!
            </div>
            <span class="badge-pill badge-paid">Active Now</span>
        `;
    }

    function syncSpecialsPrices() {
        document.querySelectorAll('.special__card').forEach(card => {
            const title = card.querySelector('h4')?.textContent.trim().toLowerCase();
            const matched = menuItems.find(m => m.name.toLowerCase().includes(title));
            const priceEl = card.querySelector('.price');
            if (matched && priceEl) {
                const sym = publicPricing.currencySymbol || '$';
                if (matched.discountPercent > 0) {
                    priceEl.innerHTML = `${sym}${matched.effectivePrice.toFixed(2)} <span class="price-strike">${sym}${matched.price.toFixed(2)}</span>`;
                } else {
                    priceEl.textContent = `${sym}${matched.effectivePrice.toFixed(2)}`;
                }
            }
        });
    }

    function syncPaymentModeOptions() {
        if (!paymentModeSelect) return;
        const pm = publicPricing.paymentMethods || { card: true, upi: true, cod: true };
        const options = [
            { value: 'Credit / Debit Card', label: '💳 Credit / Debit Card (Gateway)', enabled: pm.card !== false },
            { value: 'UPI / Online QR', label: '📱 UPI / QR Code (Gateway)', enabled: pm.upi !== false },
            { value: 'Cash on Delivery', label: '💵 Cash on Delivery / Table', enabled: pm.cod !== false }
        ].filter(o => o.enabled);

        if (options.length === 0) {
            options.push({ value: 'Credit / Debit Card', label: '💳 Credit / Debit Card', enabled: true });
        }

        const prev = paymentModeSelect.value;
        paymentModeSelect.innerHTML = options.map(o => `<option value="${o.value}">${o.label}</option>`).join('');
        if (options.some(o => o.value === prev)) {
            paymentModeSelect.value = prev;
        }
        updateCheckoutSubmitLabel();
    }

    function updateCheckoutSubmitLabel() {
        if (!checkoutSubmitBtn || !paymentModeSelect) return;
        const mode = paymentModeSelect.value;
        if (mode === 'Cash on Delivery') {
            checkoutSubmitBtn.innerHTML = '<i class="ri-checkbox-circle-fill"></i> Place Cash Order Now';
        } else {
            checkoutSubmitBtn.innerHTML = '<i class="ri-lock-2-fill"></i> Proceed to Payment Gateway →';
        }
    }

    paymentModeSelect?.addEventListener('change', updateCheckoutSubmitLabel);
    orderTypeSelect?.addEventListener('change', () => {
        refreshCartAndQuote().then(() => {
            if (checkoutModal?.open) renderCheckoutSummary();
        });
    });

    // =========================================================================
    // Cart & Server-Authoritative Quote Functions
    // =========================================================================
    function saveCart() {
        try {
            localStorage.setItem('foodman_cart', JSON.stringify(cart));
        } catch {
            // ignore storage errors
        }
    }

    async function refreshCartAndQuote() {
        const totalCount = cart.reduce((sum, item) => sum + item.quantity, 0);
        if (cartBadge) {
            cartBadge.textContent = totalCount;
            cartBadge.style.display = totalCount > 0 ? 'inline-flex' : 'none';
            cartBadge.classList.add('bump');
            setTimeout(() => cartBadge.classList.remove('bump'), 300);
        }

        if (!cartItemsContainer) return;

        if (cart.length === 0) {
            latestServerQuote = null;
            cartItemsContainer.innerHTML = `
                <div class="cart-empty">
                    <i class="ri-shopping-basket-line"></i>
                    <h4>Your Cart is Empty</h4>
                    <p>Looks like you haven't added any appetizing dishes yet.</p>
                    <a href="#menu" class="btn btn-sm" id="empty-browse-btn">Browse Menu</a>
                </div>
            `;
            document.getElementById('empty-browse-btn')?.addEventListener('click', (e) => {
                e.preventDefault();
                closeCart();
                navigateToPage('menu', true);
            });

            const sym = publicPricing.currencySymbol || '$';
            if (cartSubtotalEl) cartSubtotalEl.textContent = `${sym}0.00`;
            if (cartDeliveryEl) cartDeliveryEl.textContent = `${sym}0.00`;
            if (cartTotalEl) cartTotalEl.textContent = `${sym}0.00`;
            if (storeOfferRow) storeOfferRow.style.display = 'none';
            if (discountRow) discountRow.style.display = 'none';
            if (taxRow) taxRow.style.display = 'none';
            if (checkoutBtn) checkoutBtn.disabled = true;
            return;
        }

        if (checkoutBtn) checkoutBtn.disabled = false;
        const sym = publicPricing.currencySymbol || '$';

        cartItemsContainer.innerHTML = cart.map(item => {
            const itemTotal = item.price * item.quantity;
            return `
                <div class="cart-item" data-id="${escapeHtml(item.id)}">
                    <img src="${escapeHtml(item.image)}" alt="${escapeHtml(item.name)}" class="cart-item__img" onerror="this.src='assests.jpeg'">
                    <div class="cart-item__info">
                        <h5>${escapeHtml(item.name)}</h5>
                        <p class="cart-item__price">${sym}${Number(item.price).toFixed(2)}</p>
                        <div class="cart-item__qty-controls">
                            <button class="qty-btn qty-btn--minus" data-id="${escapeHtml(item.id)}" aria-label="Decrease quantity">
                                <i class="ri-subtract-line"></i>
                            </button>
                            <span class="qty-val">${item.quantity}</span>
                            <button class="qty-btn qty-btn--plus" data-id="${escapeHtml(item.id)}" aria-label="Increase quantity">
                                <i class="ri-add-line"></i>
                            </button>
                        </div>
                    </div>
                    <div class="cart-item__actions">
                        <span class="cart-item__total">${sym}${itemTotal.toFixed(2)}</span>
                        <button class="remove-btn" data-id="${escapeHtml(item.id)}" aria-label="Remove item">
                            <i class="ri-delete-bin-line"></i>
                        </button>
                    </div>
                </div>
            `;
        }).join('');

        // Ask server for authoritative quote (prices, owner discounts, promo validation, delivery fee, tax)
        try {
            const quote = await apiRequest('/api/checkout/quote', {
                method: 'POST',
                body: JSON.stringify({
                    items: cart.map(ci => ({ id: ci.id, quantity: ci.quantity })),
                    couponCode: appliedCouponCode,
                    orderType: orderTypeSelect?.value || 'Home Delivery'
                })
            });
            latestServerQuote = quote;
            applyQuoteToCartSummary(quote);
        } catch {
            // Fallback display when previewing offline without server
            const sub = cart.reduce((s, i) => s + (Number(i.price) * Number(i.quantity)), 0);
            const del = sub >= 30 ? 0 : 2.99;
            if (cartSubtotalEl) cartSubtotalEl.textContent = `${sym}${sub.toFixed(2)}`;
            if (cartDeliveryEl) cartDeliveryEl.textContent = del === 0 ? 'FREE' : `${sym}${del.toFixed(2)}`;
            if (cartTotalEl) cartTotalEl.textContent = `${sym}${(sub + del).toFixed(2)}`;
        }
    }

    function applyQuoteToCartSummary(quote) {
        const sym = quote.currencySymbol || '$';
        if (cartSubtotalEl) cartSubtotalEl.textContent = `${sym}${quote.subtotal.toFixed(2)}`;

        if (storeOfferRow) {
            if (quote.storeDiscountAmount > 0) {
                storeOfferRow.style.display = 'flex';
                if (storeOfferLabelEl) storeOfferLabelEl.textContent = quote.storeDiscountLabel || 'Owner Special';
                if (cartStoreDiscountEl) cartStoreDiscountEl.textContent = `-${sym}${quote.storeDiscountAmount.toFixed(2)}`;
            } else {
                storeOfferRow.style.display = 'none';
            }
        }

        if (discountRow) {
            if (quote.couponDiscountAmount > 0 && quote.appliedCoupon) {
                discountRow.style.display = 'flex';
                if (cartDiscountEl) {
                    cartDiscountEl.textContent = `-${sym}${quote.couponDiscountAmount.toFixed(2)} (${quote.appliedCoupon.code})`;
                }
            } else {
                discountRow.style.display = 'none';
            }
        }

        if (cartDeliveryEl) {
            cartDeliveryEl.textContent = quote.deliveryFee === 0 ? 'FREE' : `${sym}${quote.deliveryFee.toFixed(2)}`;
            cartDeliveryEl.classList.toggle('text-success', quote.deliveryFee === 0);
        }

        if (taxRow) {
            if (quote.taxAmount > 0) {
                taxRow.style.display = 'flex';
                if (taxLabelEl) taxLabelEl.textContent = `Tax (${quote.taxRatePercent}%)`;
                if (cartTaxEl) cartTaxEl.textContent = `${sym}${quote.taxAmount.toFixed(2)}`;
            } else {
                taxRow.style.display = 'none';
            }
        }

        if (cartTotalEl) cartTotalEl.textContent = `${sym}${quote.grandTotal.toFixed(2)}`;
    }

    function addToCart(item, notify = true) {
        if (item.available === false) {
            showToast(`${item.name} is currently unavailable`, 'warning');
            return;
        }
        const existing = cart.find(ci => ci.id === item.id);
        if (existing) {
            existing.quantity += 1;
        } else {
            cart.push({
                id: item.id,
                name: item.name,
                price: parseFloat(item.effectivePrice ?? item.price),
                image: item.image,
                quantity: 1
            });
        }
        saveCart();
        refreshCartAndQuote();
        if (notify) {
            showToast(`Added ${item.name} to cart!`, 'success');
        }
    }

    function updateItemQuantity(id, change) {
        const index = cart.findIndex(ci => ci.id === id);
        if (index > -1) {
            cart[index].quantity += change;
            if (cart[index].quantity <= 0) {
                const removedName = cart[index].name;
                cart.splice(index, 1);
                showToast(`Removed ${removedName} from cart`, 'info');
            }
            saveCart();
            refreshCartAndQuote();
        }
    }

    function removeFromCart(id) {
        const index = cart.findIndex(ci => ci.id === id);
        if (index > -1) {
            const removedName = cart[index].name;
            cart.splice(index, 1);
            saveCart();
            refreshCartAndQuote();
            showToast(`Removed ${removedName} from cart`, 'info');
        }
    }

    function openCart() {
        cartSidebar?.classList.add('open');
        cartOverlay?.classList.add('open');
        document.body.classList.add('no-scroll');
    }

    function closeCart() {
        cartSidebar?.classList.remove('open');
        cartOverlay?.classList.remove('open');
        document.body.classList.remove('no-scroll');
    }

    cartToggleBtn?.addEventListener('click', openCart);
    closeCartBtn?.addEventListener('click', closeCart);
    cartOverlay?.addEventListener('click', closeCart);

    cartItemsContainer?.addEventListener('click', (e) => {
        const minusBtn = e.target.closest('.qty-btn--minus');
        const plusBtn = e.target.closest('.qty-btn--plus');
        const removeBtn = e.target.closest('.remove-btn');
        if (minusBtn) updateItemQuantity(minusBtn.dataset.id, -1);
        else if (plusBtn) updateItemQuantity(plusBtn.dataset.id, 1);
        else if (removeBtn) removeFromCart(removeBtn.dataset.id);
    });

    // Server-validated Promo Code Check (Owner-configured codes only)
    applyCouponBtn?.addEventListener('click', async () => {
        const code = couponInput.value.trim().toUpperCase();
        if (!code) {
            appliedCouponCode = '';
            await refreshCartAndQuote();
            showToast('Cleared promo code', 'info');
            return;
        }
        if (cart.length === 0) {
            showToast('Add dishes to cart before applying a promo code', 'warning');
            return;
        }
        try {
            const quote = await apiRequest('/api/checkout/quote', {
                method: 'POST',
                body: JSON.stringify({
                    items: cart.map(ci => ({ id: ci.id, quantity: ci.quantity })),
                    couponCode: code,
                    orderType: orderTypeSelect?.value || 'Home Delivery'
                })
            });
            if (quote.appliedCoupon) {
                appliedCouponCode = quote.appliedCoupon.code;
                latestServerQuote = quote;
                applyQuoteToCartSummary(quote);
                showToast(`🎉 ${quote.couponMessage}`, 'success');
            } else {
                appliedCouponCode = '';
                latestServerQuote = quote;
                applyQuoteToCartSummary(quote);
                showToast(quote.couponMessage || 'Invalid promo code', 'warning');
            }
        } catch (err) {
            showToast(err.message, 'warning');
        }
    });

    // =========================================================================
    // Render Full Menu (Reflects Live Server Prices & Owner Item Discounts)
    // =========================================================================
    let currentCategory = 'all';
    let currentDiet = 'all';
    let currentSearch = '';

    function renderMenu() {
        if (!menuGrid) return;
        const sym = publicPricing.currencySymbol || '$';

        const filtered = menuItems.filter(item => {
            const matchesCategory = currentCategory === 'all' || item.category === currentCategory;
            const matchesDiet = currentDiet === 'all' || item.diet === currentDiet;
            const matchesSearch = currentSearch === '' ||
                item.name.toLowerCase().includes(currentSearch.toLowerCase()) ||
                item.description.toLowerCase().includes(currentSearch.toLowerCase());
            return matchesCategory && matchesDiet && matchesSearch;
        });

        if (filtered.length === 0) {
            menuGrid.innerHTML = `
                <div class="menu-empty">
                    <i class="ri-search-eye-line"></i>
                    <h3>No Dishes Found</h3>
                    <p>We couldn't find any dish matching your current filter.</p>
                    <button class="btn btn-sm" id="reset-filter-btn">Reset Filters</button>
                </div>
            `;
            document.getElementById('reset-filter-btn')?.addEventListener('click', () => {
                currentCategory = 'all';
                currentDiet = 'all';
                currentSearch = '';
                if (menuSearchInput) menuSearchInput.value = '';
                menuFilterBtns.forEach(btn => btn.classList.toggle('active', btn.dataset.category === 'all'));
                dietFilterBtns.forEach(btn => btn.classList.toggle('active', btn.dataset.diet === 'all'));
                renderMenu();
            });
            return;
        }

        menuGrid.innerHTML = filtered.map(dish => {
            const dietClass = dish.diet === 'veg' ? 'diet-badge--veg' : 'diet-badge--non-veg';
            const dietIcon = dish.diet === 'veg' ? '🌱 Veg' : '🍗 Non-Veg';
            const hasDiscount = dish.discountPercent > 0;
            const isSoldOut = dish.available === false;

            return `
                <div class="menu-card ${isSoldOut ? 'sold-out-card' : ''}" data-id="${escapeHtml(dish.id)}">
                    <div class="menu-card__image-box">
                        <img src="${escapeHtml(dish.image)}" alt="${escapeHtml(dish.name)}" loading="lazy" onerror="this.src='assests.jpeg'">
                        <span class="diet-badge ${dietClass}">${dietIcon}</span>
                        ${dish.spicy ? '<span class="spicy-badge" title="Spicy"><i class="ri-fire-fill"></i> Spicy</span>' : ''}
                        ${hasDiscount ? `<span class="tag-badge" style="background:#16a34a;color:#fff;">${dish.discountPercent}% OFF</span>` : (dish.badge ? `<span class="tag-badge">${escapeHtml(dish.badge)}</span>` : '')}
                    </div>
                    <div class="menu-card__body">
                        <div class="menu-card__meta">
                            <span class="meta-item"><i class="ri-time-line"></i> ${escapeHtml(dish.time)}</span>
                            <span class="meta-item"><i class="ri-fire-line"></i> ${escapeHtml(dish.calories)}</span>
                            <span class="meta-rating"><i class="ri-star-fill"></i> ${dish.rating}.0 (${dish.reviews})</span>
                        </div>
                        <h4 class="menu-card__title">${escapeHtml(dish.name)}</h4>
                        <p class="menu-card__desc">${escapeHtml(dish.description)}</p>
                        <div class="menu-card__footer">
                            <div class="price-wrap">
                                <span class="menu-card__price">${sym}${Number(dish.effectivePrice).toFixed(2)}</span>
                                ${hasDiscount ? `<span class="price-strike">${sym}${Number(dish.price).toFixed(2)}</span>` : ''}
                            </div>
                            <button class="btn btn-sm add-cart-btn" data-id="${escapeHtml(dish.id)}" ${isSoldOut ? 'disabled' : ''}>
                                <i class="ri-shopping-bag-3-line"></i> ${isSoldOut ? 'Sold Out' : 'Add to Cart'}
                            </button>
                        </div>
                    </div>
                </div>
            `;
        }).join('');
    }

    menuFilterBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            menuFilterBtns.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            currentCategory = btn.dataset.category;
            renderMenu();
        });
    });

    dietFilterBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            dietFilterBtns.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            currentDiet = btn.dataset.diet;
            renderMenu();
        });
    });

    menuSearchInput?.addEventListener('input', (e) => {
        currentSearch = e.target.value.trim();
        renderMenu();
    });

    menuGrid?.addEventListener('click', (e) => {
        const addBtn = e.target.closest('.add-cart-btn');
        if (addBtn) {
            const item = menuItems.find(m => m.id === addBtn.dataset.id);
            if (item) addToCart(item);
        }
    });

    document.querySelectorAll('.special__card').forEach(card => {
        const btn = card.querySelector('.btn');
        const title = card.querySelector('h4')?.textContent.trim();
        btn?.addEventListener('click', () => {
            const matched = menuItems.find(m => m.name.toLowerCase().includes(title?.toLowerCase()));
            if (matched) addToCart(matched);
            else showToast('Item still loading, please try again', 'info');
        });
    });

    // =========================================================================
    // Checkout & Secure Payment Gateway Flow
    // =========================================================================
    checkoutBtn?.addEventListener('click', async () => {
        if (cart.length === 0) {
            showToast('Your cart is empty', 'warning');
            return;
        }
        closeCart();
        await refreshCartAndQuote();
        renderCheckoutSummary();
        checkoutModal?.showModal();
    });

    closeCheckoutBtn?.addEventListener('click', () => checkoutModal?.close());
    checkoutModal?.addEventListener('click', (e) => {
        if (e.target === checkoutModal) checkoutModal.close();
    });

    function renderCheckoutSummary() {
        const summaryList = document.getElementById('checkout-summary-list');
        const summaryTotal = document.getElementById('checkout-summary-total');
        if (!summaryList || !summaryTotal || !latestServerQuote) return;

        const q = latestServerQuote;
        const sym = q.currencySymbol || '$';

        summaryList.innerHTML = q.items.map(item => `
            <div class="summary-item">
                <span>${escapeHtml(item.name)} × ${item.quantity}</span>
                <span>${sym}${item.lineTotal.toFixed(2)}</span>
            </div>
        `).join('');

        summaryTotal.innerHTML = `
            <div class="summary-row"><span>Subtotal:</span> <strong>${sym}${q.subtotal.toFixed(2)}</strong></div>
            ${q.storeDiscountAmount > 0 ? `<div class="summary-row text-success"><span>${escapeHtml(q.storeDiscountLabel)}:</span> <strong>-${sym}${q.storeDiscountAmount.toFixed(2)}</strong></div>` : ''}
            ${q.couponDiscountAmount > 0 ? `<div class="summary-row text-success"><span>Promo (${escapeHtml(q.appliedCoupon?.code)}):</span> <strong>-${sym}${q.couponDiscountAmount.toFixed(2)}</strong></div>` : ''}
            <div class="summary-row"><span>Delivery:</span> <strong>${q.deliveryFee === 0 ? 'FREE' : sym + q.deliveryFee.toFixed(2)}</strong></div>
            ${q.taxAmount > 0 ? `<div class="summary-row"><span>Tax (${q.taxRatePercent}%):</span> <strong>${sym}${q.taxAmount.toFixed(2)}</strong></div>` : ''}
            <div class="summary-row summary-row--total"><span>Grand Total:</span> <strong>${sym}${q.grandTotal.toFixed(2)}</strong></div>
        `;
    }

    checkoutForm?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const formData = new FormData(checkoutForm);
        const payload = {
            items: cart.map(ci => ({ id: ci.id, quantity: ci.quantity })),
            couponCode: appliedCouponCode,
            customerName: String(formData.get('customerName') || '').trim(),
            customerPhone: String(formData.get('customerPhone') || '').trim(),
            orderType: String(formData.get('orderType') || 'Home Delivery'),
            paymentMode: String(formData.get('paymentMode') || 'Cash on Delivery'),
            customerAddress: String(formData.get('customerAddress') || '').trim(),
            customerNotes: String(formData.get('customerNotes') || '').trim()
        };

        checkoutSubmitBtn.disabled = true;
        try {
            if (payload.paymentMode === 'Cash on Delivery') {
                const receipt = await apiRequest('/api/orders/cod', {
                    method: 'POST',
                    body: JSON.stringify(payload)
                });
                finalizeOrderSuccess(receipt);
            } else {
                const session = await apiRequest('/api/payments/create-session', {
                    method: 'POST',
                    body: JSON.stringify(payload)
                });
                checkoutModal?.close();
                openPaymentGatewayModal(session, payload.customerName);
            }
        } catch (err) {
            showToast(err.message, 'warning');
        } finally {
            checkoutSubmitBtn.disabled = false;
        }
    });

    function generateDeterministicQrSvg(seedStr) {
        const size = 21;
        let cells = '';
        let hash = 2166136261;
        for (let i = 0; i < seedStr.length; i++) {
            hash ^= seedStr.charCodeAt(i);
            hash = Math.imul(hash, 16777619);
        }
        const isFinder = (r, c) =>
            (r < 7 && c < 7) || (r < 7 && c >= size - 7) || (r >= size - 7 && c < 7);
        for (let r = 0; r < size; r++) {
            for (let c = 0; c < size; c++) {
                let dark = false;
                if (isFinder(r, c)) {
                    const lr = r >= size - 7 ? r - (size - 7) : r;
                    const lc = c >= size - 7 ? c - (size - 7) : c;
                    dark = lr === 0 || lr === 6 || lc === 0 || lc === 6 || (lr >= 2 && lr <= 4 && lc >= 2 && lc <= 4);
                } else {
                    const v = ((hash >>> ((r * size + c) % 24)) ^ (r * 31 + c * 17)) & 3;
                    dark = v === 0 || v === 2;
                }
                if (dark) {
                    cells += `<rect x="${c}" y="${r}" width="1" height="1" fill="#18181b"/>`;
                }
            }
        }
        return `<svg viewBox="0 0 ${size} ${size}" xmlns="http://www.w3.org/2000/svg">${cells}</svg>`;
    }

    function openPaymentGatewayModal(session, customerName) {
        activePaymentSession = session;
        const sym = session.currencySymbol || '$';
        gwSessionMeta.textContent = `Session: ${session.sessionId} • ${session.provider.toUpperCase()}`;
        gwAmountDisplay.textContent = `${sym}${session.amount.toFixed(2)}`;
        gwModeBadge.textContent = session.mode.toUpperCase();
        gwModeBadge.classList.toggle('live', session.mode === 'live');

        const isUpi = session.paymentMode === 'UPI / Online QR';
        gwCardFields.style.display = isUpi ? 'none' : 'block';
        gwUpiFields.style.display = isUpi ? 'block' : 'none';
        gwSandboxHelper.style.display = !isUpi && session.mode === 'sandbox' ? 'flex' : 'none';

        paymentGatewayForm.reset();
        if (!isUpi) {
            gwCardHolder.value = customerName || '';
        } else {
            gwQrVisual.innerHTML = generateDeterministicQrSvg(session.sessionId + ':' + session.amount);
        }

        gwPaySubmitBtn.disabled = false;
        gwPaySubmitBtn.innerHTML = `<i class="ri-shield-check-fill"></i> Pay ${sym}${session.amount.toFixed(2)} Securely`;
        paymentGatewayModal?.showModal();
    }

    // Format card number & expiry cleanly
    gwCardNumber?.addEventListener('input', (e) => {
        const digits = e.target.value.replace(/\D/g, '').slice(0, 16);
        e.target.value = digits.replace(/(\d{4})(?=\d)/g, '$1 ');
    });
    gwCardExpiry?.addEventListener('input', (e) => {
        const digits = e.target.value.replace(/\D/g, '').slice(0, 4);
        e.target.value = digits.length > 2 ? `${digits.slice(0, 2)}/${digits.slice(2)}` : digits;
    });

    fillTestCardBtn?.addEventListener('click', () => {
        gwCardNumber.value = '4111 1111 1111 1111';
        gwCardExpiry.value = '12/29';
        gwCardCvv.value = '742';
        if (!gwCardHolder.value.trim()) gwCardHolder.value = 'Test Diner';
    });

    closeGatewayBtn?.addEventListener('click', () => {
        activePaymentSession = null;
        paymentGatewayModal?.close();
    });

    paymentGatewayForm?.addEventListener('submit', async (e) => {
        e.preventDefault();
        if (!activePaymentSession) return;

        const isUpi = activePaymentSession.paymentMode === 'UPI / Online QR';
        let paymentDetails = {};

        if (isUpi) {
            paymentDetails = {
                upiId: gwUpiId.value.trim(),
                qrConfirmed: gwQrConfirmed.checked
            };
        } else {
            const [mm, yy] = (gwCardExpiry.value || '').split('/');
            paymentDetails = {
                cardHolder: gwCardHolder.value.trim(),
                cardNumber: gwCardNumber.value.replace(/\s+/g, ''),
                expMonth: Number(mm),
                expYear: Number(yy),
                cvv: gwCardCvv.value.trim()
            };
        }

        gwPaySubmitBtn.disabled = true;
        gwPaySubmitBtn.innerHTML = '<i class="ri-loader-4-line"></i> Verifying with Gateway...';

        try {
            const receipt = await apiRequest('/api/payments/confirm', {
                method: 'POST',
                body: JSON.stringify({
                    sessionId: activePaymentSession.sessionId,
                    signature: activePaymentSession.signature,
                    methodType: isUpi ? 'upi' : 'card',
                    paymentDetails
                })
            });
            activePaymentSession = null;
            paymentGatewayModal?.close();
            finalizeOrderSuccess(receipt);
        } catch (err) {
            showToast(err.message, 'warning');
            const sym = activePaymentSession.currencySymbol || '$';
            gwPaySubmitBtn.disabled = false;
            gwPaySubmitBtn.innerHTML = `<i class="ri-shield-check-fill"></i> Pay ${sym}${activePaymentSession.amount.toFixed(2)} Securely`;
        }
    });

    function finalizeOrderSuccess(receipt) {
        const sym = receipt.currencySymbol || '$';
        document.getElementById('success-order-id').textContent = '#' + receipt.orderId;
        document.getElementById('success-customer-name').textContent = receipt.customerName;
        document.getElementById('success-order-type').textContent = receipt.orderType;
        document.getElementById('success-payment-status').textContent = receipt.paymentStatus + (receipt.paymentInstrument ? ` (${receipt.paymentInstrument})` : '');
        document.getElementById('success-order-amount').textContent = `${sym}${Number(receipt.grandTotal).toFixed(2)}`;

        const txnRow = document.getElementById('success-txn-row');
        const txnIdEl = document.getElementById('success-txn-id');
        if (receipt.transactionId) {
            txnRow.style.display = 'block';
            txnIdEl.textContent = receipt.transactionId;
        } else {
            txnRow.style.display = 'none';
        }

        // Store ONLY this customer's own order ID & client name in sessionStorage (tab-private)
        try {
            sessionStorage.setItem('foodman_my_last_order', JSON.stringify({
                orderId: receipt.orderId,
                customerName: receipt.customerName
            }));
        } catch {
            // ignore
        }

        lastConfirmedOrderReceipt = receipt;

        cart = [];
        appliedCouponCode = '';
        if (couponInput) couponInput.value = '';
        saveCart();
        refreshCartAndQuote();
        checkoutModal?.close();
        checkoutForm?.reset();
        updateCheckoutSubmitLabel();

        orderSuccessModal?.showModal();
        showToast(`🎉 Order #${receipt.orderId} confirmed!`, 'success');
    }

    // =========================================================================
    // Printable & Downloadable Receipts (Orders & Table Reservations)
    // =========================================================================
    let lastConfirmedOrderReceipt = null;
    let lastTrackedOrderReceipt = null;
    let lastConfirmedReservation = null;
    const printableReceiptSheet = document.getElementById('printable-receipt-sheet');
    const trackReceiptActions = document.getElementById('track-receipt-actions');
    const reservationSuccessModal = document.getElementById('reservation-success-modal');
    const closeResSuccessBtn = document.getElementById('close-res-success-btn');

    function buildReceiptShell(title, referenceLabel, referenceVal, bodyHtml) {
        return `
            <div style="font-family:'Segoe UI',Arial,sans-serif;max-width:640px;margin:0 auto;border:2px solid #fc7f09;border-radius:14px;padding:24px;background:#fff;color:#18181b;">
                <div style="display:flex;justify-content:space-between;align-items:flex-start;border-bottom:2px dashed #e5e7eb;padding-bottom:14px;margin-bottom:16px;">
                    <div>
                        <h2 style="margin:0;color:#fc7f09;font-size:22px;">FoodMan Restaurant</h2>
                        <div style="font-size:12px;color:#52525b;margin-top:4px;">42 Flavor Street, Gourmet Plaza, Suite 101 &bull; +1 (555) 234-5678</div>
                    </div>
                    <div style="text-align:right;">
                        <div style="font-size:11px;text-transform:uppercase;color:#71717a;font-weight:700;">${escapeHtml(referenceLabel)}</div>
                        <div style="font-size:18px;font-weight:800;color:#18181b;">#${escapeHtml(referenceVal)}</div>
                    </div>
                </div>
                <h3 style="margin:0 0 14px;font-size:16px;text-transform:uppercase;letter-spacing:0.05em;color:#18181b;">${escapeHtml(title)}</h3>
                ${bodyHtml}
                <div style="margin-top:20px;padding-top:12px;border-top:1px dashed #d4d4d8;font-size:12px;color:#52525b;text-align:center;">
                    Please show this receipt at FoodMan Restaurant or upon delivery. Thank you for dining with us!
                </div>
            </div>
        `;
    }

    function buildOrderReceiptHtml(order) {
        const sym = order.currencySymbol || '$';
        const itemsHtml = Array.isArray(order.items) && order.items.length
            ? `<table style="width:100%;border-collapse:collapse;margin:14px 0;font-size:13px;">
                <thead>
                    <tr style="background:#fafaf9;border-bottom:1px solid #e5e7eb;">
                        <th style="text-align:left;padding:8px;">Dish</th>
                        <th style="text-align:center;padding:8px;">Qty</th>
                        <th style="text-align:right;padding:8px;">Amount</th>
                    </tr>
                </thead>
                <tbody>
                    ${order.items.map(i => `
                        <tr style="border-bottom:1px solid #f4f4f5;">
                            <td style="padding:8px;">${escapeHtml(i.name)}</td>
                            <td style="text-align:center;padding:8px;">${Number(i.quantity)}</td>
                            <td style="text-align:right;padding:8px;">${sym}${Number(i.lineTotal).toFixed(2)}</td>
                        </tr>
                    `).join('')}
                </tbody>
            </table>`
            : '';

        const bodyHtml = `
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;font-size:13px;background:#fafaf9;padding:12px;border-radius:8px;margin-bottom:12px;">
                <div><strong>Client Name:</strong> ${escapeHtml(order.customerName)}</div>
                <div><strong>Status:</strong> ${escapeHtml(order.status || 'Confirmed')}</div>
                <div><strong>Order Type:</strong> ${escapeHtml(order.orderType)}</div>
                <div><strong>Date:</strong> ${new Date(order.createdAt || Date.now()).toLocaleString()}</div>
                ${order.customerAddress ? `<div style="grid-column:span 2;"><strong>Address / Table:</strong> ${escapeHtml(order.customerAddress)}</div>` : ''}
                <div><strong>Payment:</strong> ${escapeHtml(order.paymentStatus)}${order.paymentInstrument ? ` (${escapeHtml(order.paymentInstrument)})` : ''}</div>
                ${order.transactionId ? `<div><strong>Transaction ID:</strong> <span style="font-family:monospace;">${escapeHtml(order.transactionId)}</span></div>` : ''}
            </div>
            ${itemsHtml}
            <div style="font-size:13px;display:grid;gap:4px;max-width:280px;margin-left:auto;">
                ${order.subtotal !== undefined ? `<div style="display:flex;justify-content:space-between;"><span>Subtotal</span><span>${sym}${Number(order.subtotal).toFixed(2)}</span></div>` : ''}
                ${Number(order.totalDiscount) > 0 ? `<div style="display:flex;justify-content:space-between;color:#16a34a;"><span>Discount</span><span>-${sym}${Number(order.totalDiscount).toFixed(2)}</span></div>` : ''}
                ${order.deliveryFee !== undefined ? `<div style="display:flex;justify-content:space-between;"><span>Delivery Fee</span><span>${Number(order.deliveryFee) === 0 ? 'FREE' : sym + Number(order.deliveryFee).toFixed(2)}</span></div>` : ''}
                ${Number(order.taxAmount) > 0 ? `<div style="display:flex;justify-content:space-between;"><span>Tax</span><span>${sym}${Number(order.taxAmount).toFixed(2)}</span></div>` : ''}
                <div style="display:flex;justify-content:space-between;font-size:16px;font-weight:800;border-top:2px solid #18181b;padding-top:6px;margin-top:4px;">
                    <span>Total Amount</span><span>${sym}${Number(order.grandTotal).toFixed(2)}</span>
                </div>
            </div>
        `;
        return buildReceiptShell('Official Order Receipt', 'Order ID', order.orderId, bodyHtml);
    }

    function buildReservationReceiptHtml(res) {
        const bodyHtml = `
            <div style="display:grid;gap:9px;font-size:14px;background:#fafaf9;padding:16px;border-radius:10px;">
                <div><strong>Guest Name:</strong> ${escapeHtml(res.name)}</div>
                <div><strong>Phone Number:</strong> ${escapeHtml(res.phone)}</div>
                <div><strong>Reservation Date:</strong> ${escapeHtml(res.date)}</div>
                <div><strong>Time Slot:</strong> ${escapeHtml(res.time)}</div>
                <div><strong>Party Size:</strong> ${escapeHtml(res.guests)}</div>
                <div><strong>Occasion / Seating:</strong> ${escapeHtml(res.occasion)}</div>
                ${res.notes ? `<div><strong>Special Requests:</strong> ${escapeHtml(res.notes)}</div>` : ''}
                <div><strong>Status:</strong> <span style="color:#16a34a;font-weight:700;">Confirmed</span></div>
                <div><strong>Booked On:</strong> ${new Date(res.createdAt || Date.now()).toLocaleString()}</div>
            </div>
            <p style="font-size:12px;color:#52525b;margin-top:12px;">
                Complimentary welcome drink included for your advance online reservation.
            </p>
        `;
        return buildReceiptShell('Official Table Reservation Pass', 'Booking Ref', res.id, bodyHtml);
    }

    function printReceiptHtml(innerHtml) {
        if (!printableReceiptSheet) return;
        printableReceiptSheet.innerHTML = innerHtml;
        document.body.classList.add('printing-receipt');
        const cleanup = () => document.body.classList.remove('printing-receipt');
        window.addEventListener('afterprint', cleanup, { once: true });
        window.print();
        setTimeout(cleanup, 1500);
    }

    function downloadReceiptFile(filename, innerHtml) {
        const fullDoc = `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>${escapeHtml(filename)}</title></head><body style="margin:24px;background:#f4f4f5;">${innerHtml}</body></html>`;
        const blob = new Blob([fullDoc], { type: 'text/html;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        showToast(`Saved ${filename}`, 'success');
    }

    document.getElementById('print-order-receipt-btn')?.addEventListener('click', () => {
        if (lastConfirmedOrderReceipt) printReceiptHtml(buildOrderReceiptHtml(lastConfirmedOrderReceipt));
    });
    document.getElementById('download-order-receipt-btn')?.addEventListener('click', () => {
        if (lastConfirmedOrderReceipt) {
            downloadReceiptFile(`FoodMan-Receipt-${lastConfirmedOrderReceipt.orderId}.html`, buildOrderReceiptHtml(lastConfirmedOrderReceipt));
        }
    });

    document.getElementById('print-tracked-receipt-btn')?.addEventListener('click', () => {
        if (lastTrackedOrderReceipt) printReceiptHtml(buildOrderReceiptHtml(lastTrackedOrderReceipt));
    });
    document.getElementById('download-tracked-receipt-btn')?.addEventListener('click', () => {
        if (lastTrackedOrderReceipt) {
            downloadReceiptFile(`FoodMan-Receipt-${lastTrackedOrderReceipt.orderId}.html`, buildOrderReceiptHtml(lastTrackedOrderReceipt));
        }
    });

    document.getElementById('print-res-receipt-btn')?.addEventListener('click', () => {
        if (lastConfirmedReservation) printReceiptHtml(buildReservationReceiptHtml(lastConfirmedReservation));
    });
    document.getElementById('download-res-receipt-btn')?.addEventListener('click', () => {
        if (lastConfirmedReservation) {
            downloadReceiptFile(`FoodMan-Table-${lastConfirmedReservation.id}.html`, buildReservationReceiptHtml(lastConfirmedReservation));
        }
    });

    closeResSuccessBtn?.addEventListener('click', () => reservationSuccessModal?.close());
    reservationSuccessModal?.addEventListener('click', (e) => {
        if (e.target === reservationSuccessModal) reservationSuccessModal.close();
    });

    closeSuccessBtn?.addEventListener('click', () => orderSuccessModal?.close());
    orderSuccessModal?.addEventListener('click', (e) => {
        if (e.target === orderSuccessModal) orderSuccessModal.close();
    });

    // =========================================================================
    // Private Single-Order Lookup (Client Name + Order ID)
    // =========================================================================
    trackOrderNavBtn?.addEventListener('click', () => {
        try {
            const mine = JSON.parse(sessionStorage.getItem('foodman_my_last_order') || 'null');
            if (mine) {
                trackClientNameInput.value = mine.customerName || '';
                trackOrderIdInput.value = mine.orderId || '';
            }
        } catch {
            // ignore
        }
        lastTrackedOrderReceipt = null;
        trackOrderResult.style.display = 'none';
        if (trackReceiptActions) trackReceiptActions.style.display = 'none';
        trackOrderModal?.showModal();
    });

    closeTrackBtn?.addEventListener('click', () => trackOrderModal?.close());
    trackOrderModal?.addEventListener('click', (e) => {
        if (e.target === trackOrderModal) trackOrderModal.close();
    });

    trackOrderForm?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const clientName = trackClientNameInput.value.trim();
        const orderId = trackOrderIdInput.value.trim().replace(/^#/, '');
        try {
            const data = await apiRequest('/api/orders/lookup', {
                method: 'POST',
                body: JSON.stringify({ clientName, orderId })
            });
            lastTrackedOrderReceipt = data;
            const sym = data.currencySymbol || '$';
            trackOrderResult.style.display = 'grid';
            if (trackReceiptActions) trackReceiptActions.style.display = 'grid';
            trackOrderResult.innerHTML = `
                <div><strong>Client Name:</strong> ${escapeHtml(data.customerName)}</div>
                <div><strong>Order ID:</strong> #${escapeHtml(data.orderId)}</div>
                <div><strong>Status:</strong> <span class="badge-pill badge-paid">${escapeHtml(data.status)}</span></div>
                <div><strong>Payment:</strong> ${escapeHtml(data.paymentMode)} (${escapeHtml(data.paymentStatus)})</div>
                ${data.transactionId ? `<div><strong>Transaction ID:</strong> <span class="mono-input">${escapeHtml(data.transactionId)}</span></div>` : ''}
                <div><strong>Items:</strong> ${data.items.map(i => `${escapeHtml(i.name)} × ${i.quantity}`).join(', ')}</div>
                <div><strong>Total Paid:</strong> <strong>${sym}${Number(data.grandTotal).toFixed(2)}</strong></div>
            `;
        } catch (err) {
            lastTrackedOrderReceipt = null;
            trackOrderResult.style.display = 'none';
            if (trackReceiptActions) trackReceiptActions.style.display = 'none';
            showToast(err.message, 'warning');
        }
    });

    // =========================================================================
    // Reservations, Contact & Newsletter (Private server persistence)
    // =========================================================================
    reservationForm?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const fd = new FormData(reservationForm);
        try {
            const resp = await apiRequest('/api/reservations', {
                method: 'POST',
                body: JSON.stringify({
                    resName: fd.get('resName'),
                    resPhone: fd.get('resPhone'),
                    resDate: fd.get('resDate'),
                    resTime: fd.get('resTime'),
                    resGuests: fd.get('resGuests'),
                    resOccasion: fd.get('resOccasion'),
                    resNotes: fd.get('resNotes')
                })
            });
            const rec = resp.reservation || {
                id: resp.id,
                name: fd.get('resName'),
                phone: fd.get('resPhone'),
                date: fd.get('resDate'),
                time: fd.get('resTime'),
                guests: fd.get('resGuests'),
                occasion: fd.get('resOccasion'),
                notes: fd.get('resNotes') || '',
                createdAt: new Date().toISOString()
            };
            lastConfirmedReservation = rec;

            document.getElementById('res-success-id').textContent = '#' + rec.id;
            document.getElementById('res-success-name').textContent = rec.name;
            document.getElementById('res-success-phone').textContent = rec.phone;
            document.getElementById('res-success-datetime').textContent = `${rec.date} at ${rec.time}`;
            document.getElementById('res-success-guests').textContent = `${rec.guests} (${rec.occasion})`;

            const notesRow = document.getElementById('res-success-notes-row');
            const notesEl = document.getElementById('res-success-notes');
            if (rec.notes) {
                notesRow.style.display = 'block';
                notesEl.textContent = rec.notes;
            } else {
                notesRow.style.display = 'none';
            }

            showToast(`✨ Table reserved! Ref #${rec.id}`, 'success');
            reservationForm.reset();
            if (resDateInput) resDateInput.value = new Date().toISOString().split('T')[0];
            reservationSuccessModal?.showModal();
        } catch (err) {
            showToast(err.message, 'warning');
        }
    });

    const resDateInput = document.getElementById('resDate');
    if (resDateInput) {
        const today = new Date().toISOString().split('T')[0];
        resDateInput.min = today;
        resDateInput.value = today;
    }

    contactForm?.addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            await apiRequest('/api/contact', {
                method: 'POST',
                body: JSON.stringify({
                    name: document.getElementById('contactName')?.value,
                    email: document.getElementById('contactEmail')?.value,
                    subject: document.getElementById('contactSubject')?.value,
                    message: document.getElementById('contactMessage')?.value
                })
            });
            showToast('Thank you! Your message has been sent privately to restaurant management.', 'success');
            contactForm.reset();
        } catch (err) {
            showToast(err.message, 'warning');
        }
    });

    document.getElementById('newsletter-form')?.addEventListener('submit', (e) => {
        e.preventDefault();
        const email = document.getElementById('newsletter-email')?.value;
        if (email) {
            showToast(`Subscribed ${email} for seasonal specials!`, 'success');
            e.target.reset();
        }
    });

    // =========================================================================
    // PROTECTED ADMIN & DEVELOPER PORTAL (#page-admin)
    // =========================================================================
    async function checkAdminSessionAndRender() {
        if (window.location.protocol === 'file:') {
            adminLoginView.style.display = 'flex';
            adminDashboardView.style.display = 'none';
            const note = adminLoginView?.querySelector('.admin-security-note');
            if (note) {
                note.innerHTML = `<i class="ri-lock-2-line"></i> Admin login requires the local server URL. <a href="http://localhost:4000/#admin" style="color:var(--primary-color);font-weight:700;text-decoration:underline;">Open http://localhost:4000/#admin</a>`;
            }
            return;
        }
        try {
            const me = await apiRequest('/api/auth/me');
            currentStaffUser = me;
            if (me.authenticated) {
                adminLoginView.style.display = 'none';
                adminDashboardView.style.display = 'block';
                await loadAdminOverview();
            } else {
                adminLoginView.style.display = 'flex';
                adminDashboardView.style.display = 'none';
            }
        } catch {
            adminLoginView.style.display = 'flex';
            adminDashboardView.style.display = 'none';
        }
    }

    const adminRecoveryPanel = document.getElementById('admin-recovery-panel');
    const openRecoveryBtn = document.getElementById('open-recovery-btn');
    const backToLoginBtn = document.getElementById('back-to-login-btn');
    const forgotCredentialsForm = document.getElementById('forgot-credentials-form');
    const resetCredentialsForm = document.getElementById('reset-credentials-form');
    let pendingResetTokenFromUrl = '';

    function openRecoveryPanel(prefillToken = '', role = '') {
        if (adminLoginForm) adminLoginForm.style.display = 'none';
        if (adminRecoveryPanel) adminRecoveryPanel.style.display = 'block';
        if (prefillToken) {
            pendingResetTokenFromUrl = prefillToken;
            const codeInput = document.getElementById('resetCodeOrToken');
            if (codeInput) codeInput.value = prefillToken;
        }
        if (role && document.getElementById('recRole')) {
            document.getElementById('recRole').value = role === 'developer' ? 'developer' : 'owner';
        }
    }

    function closeRecoveryPanel() {
        pendingResetTokenFromUrl = '';
        if (adminRecoveryPanel) adminRecoveryPanel.style.display = 'none';
        if (adminLoginForm) adminLoginForm.style.display = 'block';
    }

    openRecoveryBtn?.addEventListener('click', () => openRecoveryPanel());
    backToLoginBtn?.addEventListener('click', () => closeRecoveryPanel());

    forgotCredentialsForm?.addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            const resp = await apiRequest('/api/auth/forgot', {
                method: 'POST',
                body: JSON.stringify({
                    role: document.getElementById('recRole').value,
                    email: document.getElementById('recEmail').value.trim()
                })
            });
            showToast(resp.message, 'info');
        } catch (err) {
            showToast(err.message, 'warning');
        }
    });

    resetCredentialsForm?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const codeOrToken = document.getElementById('resetCodeOrToken').value.trim();
        const newUsername = document.getElementById('resetNewUsername').value.trim();
        const newPassword = document.getElementById('resetNewPassword').value;
        const confirmPassword = document.getElementById('resetConfirmPassword').value;

        if (newPassword !== confirmPassword) {
            showToast('Passwords do not match.', 'warning');
            return;
        }

        const isSixDigitCode = /^\d{6}$/.test(codeOrToken);
        try {
            const resp = await apiRequest('/api/auth/reset', {
                method: 'POST',
                body: JSON.stringify({
                    code: isSixDigitCode ? codeOrToken : '',
                    resetToken: isSixDigitCode ? '' : codeOrToken,
                    newUsername,
                    newPassword
                })
            });
            resetCredentialsForm.reset();
            forgotCredentialsForm?.reset();
            closeRecoveryPanel();
            showToast(resp.message, 'success');
        } catch (err) {
            showToast(err.message, 'warning');
        }
    });

    adminLoginForm?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const username = document.getElementById('adminUsername').value.trim();
        const password = document.getElementById('adminPassword').value;
        try {
            const resp = await apiRequest('/api/auth/login', {
                method: 'POST',
                body: JSON.stringify({ username, password })
            });
            currentStaffUser = resp;
            adminLoginForm.reset();
            showToast(`Welcome, ${resp.username} (${resp.role})!`, 'success');
            await checkAdminSessionAndRender();
        } catch (err) {
            showToast(err.message, 'warning');
        }
    });

    adminLogoutBtn?.addEventListener('click', async () => {
        await apiRequest('/api/auth/logout', { method: 'POST' });
        currentStaffUser = { authenticated: false, role: null, username: null };
        tabBtnDeveloper.style.display = 'none';
        showToast('Portal locked & logged out securely.', 'info');
        await checkAdminSessionAndRender();
    });

    adminRefreshBtn?.addEventListener('click', () => loadAdminOverview());

    // Admin Tabs switching
    document.querySelectorAll('.admin-tab-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            const tab = btn.dataset.tab;
            document.querySelectorAll('.admin-tab-btn').forEach(b => b.classList.toggle('active', b === btn));
            document.querySelectorAll('.admin-tab-panel').forEach(p => {
                p.classList.toggle('active', p.id === `admin-panel-${tab}`);
            });
        });
    });

    let cachedAdminOverview = null;

    async function loadAdminOverview() {
        try {
            const data = await apiRequest('/api/admin/overview');
            cachedAdminOverview = data;

            const rolePill = document.getElementById('admin-role-pill');
            const roleLabel = document.getElementById('admin-role-label');
            const userDisplay = document.getElementById('admin-username-display');
            const isDev = data.role === 'developer';

            rolePill.classList.toggle('developer', isDev);
            roleLabel.textContent = isDev ? 'Developer Access (Full Vault)' : 'Restaurant Owner';
            userDisplay.textContent = data.username;
            tabBtnDeveloper.style.display = isDev ? 'inline-flex' : 'none';

            // KPI Stats
            const sym = data.pricing?.currencySymbol || '$';
            document.getElementById('stat-total-orders').textContent = data.stats.totalOrders;
            document.getElementById('stat-pending-orders').textContent = data.stats.pendingOrders;
            document.getElementById('stat-total-revenue').textContent = `${sym}${Number(data.stats.totalRevenue).toFixed(2)}`;
            document.getElementById('stat-bookings-msgs').textContent = `${data.stats.totalReservations} / ${data.stats.totalMessages}`;

            renderAdminOrders(data.orders);
            renderAdminMenuTable(data.menu);
            populateOwnerDiscountAndPricingForms(data);
            renderBookingsAndMessages(data.reservations, data.messages);
            populateSecurityCredentialsForm(data);

            if (isDev) {
                await loadDeveloperVault();
            }
        } catch (err) {
            showToast(err.message, 'warning');
            if (err.status === 401) {
                await checkAdminSessionAndRender();
            }
        }
    }

    function renderAdminOrders(orders) {
        const list = document.getElementById('admin-orders-list');
        const filterVal = document.getElementById('admin-order-filter')?.value || 'all';
        const filtered = filterVal === 'all' ? orders : orders.filter(o => o.status === filterVal);

        if (filtered.length === 0) {
            list.innerHTML = '<div class="admin-card"><p style="color:var(--text-light);">No private orders match this filter yet.</p></div>';
            return;
        }

        list.innerHTML = filtered.map(o => {
            const sym = o.currencySymbol || '$';
            const payBadge = o.paymentStatus === 'Paid'
                ? 'badge-paid'
                : o.paymentStatus === 'Refunded'
                ? 'badge-refunded'
                : 'badge-pending';

            return `
                <div class="admin-order-card" data-order-id="${escapeHtml(o.orderId)}">
                    <div class="admin-order-head">
                        <div>
                            <strong style="font-size:1.05rem;color:var(--primary-color);">#${escapeHtml(o.orderId)}</strong>
                            <span style="font-size:0.8rem;color:var(--text-light);margin-left:8px;">${new Date(o.createdAt).toLocaleString()}</span>
                        </div>
                        <div style="display:flex;gap:8px;align-items:center;">
                            <span class="badge-pill ${payBadge}">${escapeHtml(o.paymentStatus)}</span>
                            <strong style="font-size:1.05rem;">${sym}${Number(o.grandTotal).toFixed(2)}</strong>
                        </div>
                    </div>
                    <div class="admin-order-meta">
                        <div><strong>Customer:</strong> ${escapeHtml(o.customerName)}</div>
                        <div><strong>Phone:</strong> ${escapeHtml(o.customerPhone)}</div>
                        <div><strong>Type:</strong> ${escapeHtml(o.orderType)}</div>
                        <div><strong>Address/Table:</strong> ${escapeHtml(o.customerAddress)}</div>
                        <div><strong>Payment:</strong> ${escapeHtml(o.paymentMode)} ${o.paymentInstrument ? `(${escapeHtml(o.paymentInstrument)})` : ''}</div>
                        ${o.transactionId ? `<div><strong>Gateway TXN:</strong> <span class="mono-input">${escapeHtml(o.transactionId)}</span></div>` : ''}
                    </div>
                    ${o.customerNotes ? `<p style="font-size:0.83rem;margin-bottom:0.65rem;"><strong>Customer Note:</strong> ${escapeHtml(o.customerNotes)}</p>` : ''}
                    <div class="admin-order-items">
                        ${(o.items || []).map(i => `<div>${escapeHtml(i.name)} × ${i.quantity} — ${sym}${Number(i.lineTotal).toFixed(2)}</div>`).join('')}
                        ${o.totalDiscount > 0 ? `<div class="text-success" style="margin-top:4px;"><strong>Discounts Applied:</strong> -${sym}${Number(o.totalDiscount).toFixed(2)} ${o.appliedCouponCode ? `(Code: ${escapeHtml(o.appliedCouponCode)})` : ''}</div>` : ''}
                    </div>
                    <div class="admin-order-controls">
                        <label style="font-size:0.8rem;font-weight:600;">Status:</label>
                        <select class="form-control order-status-select">
                            ${['Confirmed', 'Preparing', 'On The Way', 'Delivered', 'Cancelled'].map(st =>
                                `<option value="${st}" ${o.status === st ? 'selected' : ''}>${st}</option>`
                            ).join('')}
                        </select>
                        <label style="font-size:0.8rem;font-weight:600;">Owner Discount ($):</label>
                        <input type="number" step="0.01" min="0" class="form-control order-owner-discount" value="${Number(o.ownerCustomDiscount || 0)}" style="width:95px;">
                        <input type="text" class="form-control order-owner-note" placeholder="Owner internal note" value="${escapeHtml(o.ownerNote || '')}" style="min-width:170px;">
                        <button type="button" class="btn btn-sm save-order-btn">Update Order</button>
                    </div>
                </div>
            `;
        }).join('');
    }

    document.getElementById('admin-order-filter')?.addEventListener('change', () => {
        if (cachedAdminOverview) renderAdminOrders(cachedAdminOverview.orders);
    });

    document.getElementById('admin-orders-list')?.addEventListener('click', async (e) => {
        const btn = e.target.closest('.save-order-btn');
        if (!btn) return;
        const card = btn.closest('.admin-order-card');
        const orderId = card.dataset.orderId;
        const status = card.querySelector('.order-status-select').value;
        const ownerCustomDiscount = Number(card.querySelector('.order-owner-discount').value || 0);
        const ownerNote = card.querySelector('.order-owner-note').value;

        try {
            await apiRequest(`/api/admin/orders/${encodeURIComponent(orderId)}`, {
                method: 'PATCH',
                body: JSON.stringify({ status, ownerCustomDiscount, ownerNote })
            });
            showToast(`Updated order #${orderId}`, 'success');
            await loadAdminOverview();
        } catch (err) {
            showToast(err.message, 'warning');
        }
    });

    function renderAdminMenuTable(items) {
        const tbody = document.getElementById('admin-menu-tbody');
        const q = (document.getElementById('admin-menu-search')?.value || '').trim().toLowerCase();
        const filtered = q ? items.filter(i => i.name.toLowerCase().includes(q) || i.category.toLowerCase().includes(q)) : items;

        tbody.innerHTML = filtered.map(item => `
            <tr data-item-id="${escapeHtml(item.id)}">
                <td><strong>${escapeHtml(item.name)}</strong></td>
                <td>${escapeHtml(item.category)}</td>
                <td><input type="number" step="0.01" min="0.5" class="edit-dish-price" value="${Number(item.price).toFixed(2)}"></td>
                <td><input type="number" step="1" min="0" max="90" class="edit-dish-discount" value="${Number(item.discountPercent || 0)}"></td>
                <td><strong>$${Number(item.effectivePrice).toFixed(2)}</strong></td>
                <td><input type="checkbox" class="edit-dish-avail" ${item.available !== false ? 'checked' : ''}></td>
                <td><button type="button" class="btn btn-sm save-dish-btn">Save</button></td>
            </tr>
        `).join('');
    }

    document.getElementById('admin-menu-search')?.addEventListener('input', () => {
        if (cachedAdminOverview) renderAdminMenuTable(cachedAdminOverview.menu);
    });

    document.getElementById('admin-menu-tbody')?.addEventListener('click', async (e) => {
        const btn = e.target.closest('.save-dish-btn');
        if (!btn) return;
        const row = btn.closest('tr');
        const id = row.dataset.itemId;
        const price = Number(row.querySelector('.edit-dish-price').value);
        const discountPercent = Number(row.querySelector('.edit-dish-discount').value);
        const available = row.querySelector('.edit-dish-avail').checked;

        try {
            await apiRequest(`/api/admin/menu/${encodeURIComponent(id)}`, {
                method: 'PATCH',
                body: JSON.stringify({ price, discountPercent, available })
            });
            showToast('Dish price & offer updated!', 'success');
            await loadAdminOverview();
            await loadPublicCatalog();
        } catch (err) {
            showToast(err.message, 'warning');
        }
    });

    function populateOwnerDiscountAndPricingForms(data) {
        const sd = data.discounts?.storeDiscount || {};
        document.getElementById('storeDiscEnabled').checked = Boolean(sd.enabled);
        document.getElementById('storeDiscLabel').value = sd.label || 'Owner Special Offer';
        document.getElementById('storeDiscType').value = sd.type === 'flat' ? 'flat' : 'percent';
        document.getElementById('storeDiscValue').value = sd.value ?? 10;

        const p = data.pricing || {};
        document.getElementById('cfgDeliveryFee').value = p.deliveryFee ?? 2.99;
        document.getElementById('cfgFreeThreshold').value = p.freeDeliveryThreshold ?? 30;
        document.getElementById('cfgTaxRate').value = p.taxRatePercent ?? 0;
        document.getElementById('pmCard').checked = p.paymentMethods?.card !== false;
        document.getElementById('pmUpi').checked = p.paymentMethods?.upi !== false;
        document.getElementById('pmCod').checked = p.paymentMethods?.cod !== false;

        renderAdminCoupons(data.discounts?.coupons || []);

        const gw = data.gatewaySummary || {};
        document.getElementById('owner-gateway-status').innerHTML = `
            <div class="gateway-status-item"><small>Provider</small><strong>${escapeHtml(gw.provider || 'foodman_pay')}</strong></div>
            <div class="gateway-status-item"><small>Mode</small><strong>${escapeHtml((gw.mode || 'sandbox').toUpperCase())}</strong></div>
            <div class="gateway-status-item"><small>API Key (Protected)</small><strong class="mono-input">${escapeHtml(gw.apiKeyMasked)}</strong></div>
            <div class="gateway-status-item"><small>Secret Key (Developer Only)</small><strong class="mono-input">${escapeHtml(gw.secretKeyMasked)}</strong></div>
        `;
    }

    function renderAdminCoupons(coupons) {
        const container = document.getElementById('admin-coupons-list');
        if (!coupons.length) {
            container.innerHTML = '<p style="font-size:0.85rem;color:var(--text-light);">No promo codes configured.</p>';
            return;
        }
        container.innerHTML = coupons.map(c => `
            <div class="admin-coupon-row" data-code="${escapeHtml(c.code)}">
                <div>
                    <strong class="mono-input">${escapeHtml(c.code)}</strong>
                    <span class="badge-pill ${c.active !== false ? 'badge-paid' : 'badge-refunded'}" style="margin-left:6px;">
                        ${c.active !== false ? 'Active' : 'Paused'}
                    </span>
                    <div style="font-size:0.78rem;color:var(--text-light);margin-top:2px;">
                        ${c.value}${c.type === 'percent' ? '%' : '$'} Off &bull; Min order: $${Number(c.minSubtotal || 0).toFixed(2)} ${c.maxDiscount ? `&bull; Max cap: $${c.maxDiscount}` : ''}
                    </div>
                </div>
                <div style="display:flex;gap:6px;">
                    <button type="button" class="btn btn-secondary btn-sm toggle-coupon-btn" data-active="${c.active !== false}">
                        ${c.active !== false ? 'Pause' : 'Activate'}
                    </button>
                    <button type="button" class="btn btn-sm delete-coupon-btn" style="background:#ef4444;box-shadow:none;">Delete</button>
                </div>
            </div>
        `).join('');
    }

    document.getElementById('store-discount-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            await apiRequest('/api/admin/discounts/store', {
                method: 'PUT',
                body: JSON.stringify({
                    enabled: document.getElementById('storeDiscEnabled').checked,
                    label: document.getElementById('storeDiscLabel').value,
                    type: document.getElementById('storeDiscType').value,
                    value: Number(document.getElementById('storeDiscValue').value)
                })
            });
            showToast('Owner store-wide discount updated!', 'success');
            await loadAdminOverview();
            await loadPublicCatalog();
        } catch (err) {
            showToast(err.message, 'warning');
        }
    });

    document.getElementById('pricing-settings-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            await apiRequest('/api/admin/pricing', {
                method: 'PUT',
                body: JSON.stringify({
                    deliveryFee: Number(document.getElementById('cfgDeliveryFee').value),
                    freeDeliveryThreshold: Number(document.getElementById('cfgFreeThreshold').value),
                    taxRatePercent: Number(document.getElementById('cfgTaxRate').value),
                    paymentMethods: {
                        card: document.getElementById('pmCard').checked,
                        upi: document.getElementById('pmUpi').checked,
                        cod: document.getElementById('pmCod').checked
                    }
                })
            });
            showToast('Pricing, tax & payment rules saved!', 'success');
            await loadAdminOverview();
            await loadPublicCatalog();
        } catch (err) {
            showToast(err.message, 'warning');
        }
    });

    document.getElementById('create-coupon-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            await apiRequest('/api/admin/discounts/coupons', {
                method: 'POST',
                body: JSON.stringify({
                    code: document.getElementById('newCouponCode').value,
                    type: document.getElementById('newCouponType').value,
                    value: Number(document.getElementById('newCouponVal').value),
                    minSubtotal: Number(document.getElementById('newCouponMin').value || 0),
                    maxDiscount: Number(document.getElementById('newCouponMax').value || 0)
                })
            });
            e.target.reset();
            showToast('Owner promo code created!', 'success');
            await loadAdminOverview();
        } catch (err) {
            showToast(err.message, 'warning');
        }
    });

    document.getElementById('admin-coupons-list')?.addEventListener('click', async (e) => {
        const row = e.target.closest('.admin-coupon-row');
        if (!row) return;
        const code = row.dataset.code;

        if (e.target.closest('.toggle-coupon-btn')) {
            const currentlyActive = e.target.closest('.toggle-coupon-btn').dataset.active === 'true';
            await apiRequest(`/api/admin/discounts/coupons/${encodeURIComponent(code)}`, {
                method: 'PATCH',
                body: JSON.stringify({ active: !currentlyActive })
            });
            showToast(`Promo ${code} ${!currentlyActive ? 'activated' : 'paused'}`, 'info');
            await loadAdminOverview();
        } else if (e.target.closest('.delete-coupon-btn')) {
            await apiRequest(`/api/admin/discounts/coupons/${encodeURIComponent(code)}`, { method: 'DELETE' });
            showToast(`Deleted promo ${code}`, 'info');
            await loadAdminOverview();
        }
    });

    function renderBookingsAndMessages(reservations, messages) {
        const resList = document.getElementById('admin-reservations-list');
        const msgList = document.getElementById('admin-messages-list');

        resList.innerHTML = reservations.length
            ? reservations.map(r => `
                <div class="admin-feed-item">
                    <strong>${escapeHtml(r.name)}</strong> (${escapeHtml(r.guests)}) &bull; ${escapeHtml(r.date)} at ${escapeHtml(r.time)}
                    <div style="color:var(--text-light);font-size:0.8rem;">Phone: ${escapeHtml(r.phone)} &bull; ${escapeHtml(r.occasion)}</div>
                    ${r.notes ? `<div style="font-size:0.8rem;margin-top:4px;">Note: ${escapeHtml(r.notes)}</div>` : ''}
                </div>
            `).join('')
            : '<p style="color:var(--text-light);font-size:0.85rem;">No table reservations yet.</p>';

        msgList.innerHTML = messages.length
            ? messages.map(m => `
                <div class="admin-feed-item">
                    <strong>${escapeHtml(m.name)}</strong> &lt;${escapeHtml(m.email)}&gt;
                    <div style="font-weight:600;margin-top:2px;">${escapeHtml(m.subject)}</div>
                    <p style="color:var(--text-light);margin-top:4px;">${escapeHtml(m.message)}</p>
                </div>
            `).join('')
            : '<p style="color:var(--text-light);font-size:0.85rem;">No customer inquiries yet.</p>';
    }

    // ---- CREDENTIALS & RECOVERY MANAGEMENT (OWNER & DEVELOPER) ----
    function populateSecurityCredentialsForm(data) {
        document.getElementById('credNewUsername').value = data.username || '';
        document.getElementById('credCurrentPassword').value = '';
        document.getElementById('credNewPassword').value = '';
        document.getElementById('credConfirmPassword').value = '';

        const emailGroup = document.getElementById('owner-email-group');
        const emailInput = document.getElementById('credOwnerEmail');
        if (data.role === 'owner') {
            emailGroup.style.display = 'block';
            emailInput.value = data.ownerRecoveryEmail || '';
        } else {
            emailGroup.style.display = 'none';
        }
    }

    document.getElementById('change-credentials-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const currentPassword = document.getElementById('credCurrentPassword').value;
        const newUsername = document.getElementById('credNewUsername').value.trim();
        const newPassword = document.getElementById('credNewPassword').value;
        const confirmPassword = document.getElementById('credConfirmPassword').value;

        if (newPassword && newPassword !== confirmPassword) {
            showToast('New passwords do not match.', 'warning');
            return;
        }

        const payload = { currentPassword, newUsername, newPassword };
        if (cachedAdminOverview?.role === 'owner') {
            payload.ownerRecoveryEmail = document.getElementById('credOwnerEmail').value.trim();
        }

        try {
            const resp = await apiRequest('/api/admin/account/credentials', {
                method: 'PUT',
                body: JSON.stringify(payload)
            });
            showToast(resp.message, 'success');
            await loadAdminOverview();
        } catch (err) {
            showToast(err.message, 'warning');
        }
    });

    // ---- DEVELOPER ONLY API VAULT & SMTP ----
    async function loadDeveloperVault() {
        try {
            const vault = await apiRequest('/api/developer/vault');
            document.getElementById('devProvider').value = vault.provider || 'foodman_pay';
            document.getElementById('devMode').value = vault.mode || 'sandbox';
            document.getElementById('devApiKey').value = vault.apiKey || '';
            document.getElementById('devSecretKey').value = vault.secretKey || '';
            document.getElementById('devWebhookSecret').value = vault.webhookSecret || '';

            const smtp = await apiRequest('/api/developer/smtp');
            document.getElementById('smtpHost').value = smtp.host || '';
            document.getElementById('smtpPort').value = smtp.port || 587;
            document.getElementById('smtpUser').value = smtp.user || '';
            document.getElementById('smtpPass').value = '';
            document.getElementById('smtpFrom').value = smtp.from || '';
        } catch (err) {
            showToast(err.message, 'warning');
        }
    }

    document.getElementById('dev-smtp-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            const resp = await apiRequest('/api/developer/smtp', {
                method: 'PUT',
                body: JSON.stringify({
                    host: document.getElementById('smtpHost').value.trim(),
                    port: Number(document.getElementById('smtpPort').value || 587),
                    user: document.getElementById('smtpUser').value.trim(),
                    pass: document.getElementById('smtpPass').value,
                    from: document.getElementById('smtpFrom').value.trim()
                })
            });
            showToast(resp.message, 'success');
            await loadDeveloperVault();
        } catch (err) {
            showToast(err.message, 'warning');
        }
    });

    document.getElementById('dev-smtp-test-btn')?.addEventListener('click', async () => {
        try {
            const resp = await apiRequest('/api/developer/smtp/test', { method: 'POST' });
            showToast(resp.message, 'success');
        } catch (err) {
            showToast(err.message, 'warning');
        }
    });

    document.getElementById('dev-vault-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            await apiRequest('/api/developer/vault', {
                method: 'PUT',
                body: JSON.stringify({
                    provider: document.getElementById('devProvider').value,
                    mode: document.getElementById('devMode').value,
                    apiKey: document.getElementById('devApiKey').value,
                    secretKey: document.getElementById('devSecretKey').value,
                    webhookSecret: document.getElementById('devWebhookSecret').value
                })
            });
            showToast('Encrypted Payment Gateway Vault saved!', 'success');
            await loadAdminOverview();
            await loadPublicCatalog();
        } catch (err) {
            showToast(err.message, 'warning');
        }
    });

    document.getElementById('dev-rotate-keys-btn')?.addEventListener('click', async () => {
        try {
            await apiRequest('/api/developer/rotate-keys', { method: 'POST' });
            showToast('Gateway API & Secret keys rotated!', 'success');
            await loadAdminOverview();
        } catch (err) {
            showToast(err.message, 'warning');
        }
    });

    // =========================================================================
    // Initialize App
    // =========================================================================
    loadPublicCatalog();
    navigateToPage(window.location.hash || '#home', false);
});
