import {
  ArrowRight,
  Check,
  ChevronLeft,
  ChevronRight,
  LockKeyhole,
  Menu,
  PackageCheck,
  Search,
  ShieldCheck,
  ShoppingBag,
  ShoppingCart,
  Sparkles,
  Star,
  Trash2,
  UserRound,
  X,
} from 'lucide-react'
import React, { useEffect, useMemo, useState } from 'react'
import { createRoot } from 'react-dom/client'
import './styles.css'

type Product = {
  id: string
  name: string
  title: string
  brand: string
  category: string
  price: number
  old_price: number
  discount: number
  rating: number
  stock_status: string
  image: string
  description: string
  tags: string[]
  featured: boolean
}

type User = { id: string; name: string; email: string; role: string }
type CartItem = { product_id: string; title: string; price: number; quantity: number; image?: string }
type Order = { id: string; created_at: string; total: number; status: string; items: CartItem[] }

const categories = ['All', 'Electronics', 'Fashion', 'Books', 'Home', 'Security Gadgets', 'Accessories']

const api = async <T,>(path: string, options: RequestInit = {}): Promise<T> => {
  const token = localStorage.getItem('demoShopToken')
  const headers = new Headers(options.headers)
  headers.set('Content-Type', 'application/json')
  if (token) headers.set('Authorization', `Bearer ${token}`)
  // This relative URL works at both / and WADS' /api/proxy/ mount point.
  const response = await fetch(`api/${path.replace(/^\/+/, '')}`, { ...options, headers })
  const data = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(data.detail?.error || data.error || 'request_failed')
  return data as T
}

function App() {
  const [route, setRoute] = useState(location.hash.replace(/^#\/?/, '') || '')
  const [products, setProducts] = useState<Product[]>([])
  const [query, setQuery] = useState('')
  const [submittedQuery, setSubmittedQuery] = useState('')
  const [category, setCategory] = useState('All')
  const [loading, setLoading] = useState(true)
  const [user, setUser] = useState<User | null>(null)
  const [cart, setCart] = useState<CartItem[]>([])
  const [orders, setOrders] = useState<Order[]>([])
  const [message, setMessage] = useState('Protected by WADS · All products and payments are fictional')
  const [cartOpen, setCartOpen] = useState(false)
  const [menuOpen, setMenuOpen] = useState(false)

  useEffect(() => {
    const update = () => {
      setRoute(location.hash.replace(/^#\/?/, '') || '')
      setMenuOpen(false)
      window.scrollTo({ top: 0, behavior: 'smooth' })
    }
    window.addEventListener('hashchange', update)
    return () => window.removeEventListener('hashchange', update)
  }, [])

  useEffect(() => {
    void loadProducts('', 'All')
    if (localStorage.getItem('demoShopToken')) {
      void api<{ user: User }>('profile')
        .then((data) => setUser(data.user))
        .catch(() => localStorage.removeItem('demoShopToken'))
      void refreshCart()
      void refreshOrders()
    }
  }, [])

  const selected = useMemo(
    () => products.find((product) => route === `product/${product.id}`),
    [products, route],
  )
  const cartCount = cart.reduce((total, item) => total + item.quantity, 0)
  const featured = products.filter((product) => product.featured).slice(0, 4)

  async function loadProducts(search: string, nextCategory: string) {
    setLoading(true)
    try {
      const params = new URLSearchParams()
      if (search) params.set('q', search)
      if (nextCategory !== 'All') params.set('category', nextCategory)
      const endpoint = params.size ? `products/search?${params.toString()}` : 'products'
      const data = await api<{ items: Product[] }>(endpoint)
      setProducts(data.items)
    } catch {
      setProducts([])
      setMessage('The catalog could not be loaded. Please try again.')
    } finally {
      setLoading(false)
    }
  }

  async function refreshCart() {
    const data = await api<{ items: CartItem[] }>('cart')
    setCart(data.items)
  }

  async function refreshOrders() {
    const data = await api<{ items: Order[] }>('orders')
    setOrders(data.items)
  }

  async function searchProducts(event?: React.FormEvent) {
    event?.preventDefault()
    setSubmittedQuery(query)
    await loadProducts(query, category)
    setMessage(query ? `Showing safe search results for “${query}”` : 'Showing the complete demo catalog')
    if (route !== '') location.hash = '#/'
  }

  async function selectCategory(value: string) {
    setCategory(value)
    await loadProducts(query, value)
    if (route !== '') location.hash = '#/'
  }

  async function login(email: string, password: string) {
    const data = await api<{ token: string; user: User }>('login', {
      method: 'POST', body: JSON.stringify({ email, password }),
    })
    localStorage.setItem('demoShopToken', data.token)
    setUser(data.user)
    setMessage(`Welcome back, ${data.user.name}`)
    await Promise.all([refreshCart(), refreshOrders()])
    location.hash = '#/'
  }

  async function register(name: string, email: string, password: string) {
    const data = await api<{ token: string; user: User }>('register', {
      method: 'POST', body: JSON.stringify({ name, email, password }),
    })
    localStorage.setItem('demoShopToken', data.token)
    setUser(data.user)
    setMessage(`Your demo account is ready, ${data.user.name}`)
    location.hash = '#/'
  }

  function logout() {
    localStorage.removeItem('demoShopToken')
    setUser(null)
    setCart([])
    setOrders([])
    setMessage('Signed out of the demo account')
    location.hash = '#/'
  }

  async function addToCart(product: Product) {
    if (!user) {
      setMessage('Sign in with the demo account to add products to your cart')
      location.hash = '#/login'
      return
    }
    await api('cart', { method: 'POST', body: JSON.stringify({ product_id: product.id, quantity: 1 }) })
    await refreshCart()
    setMessage(`${product.title} added to your cart`)
    setCartOpen(true)
  }

  async function updateQuantity(productId: string, quantity: number) {
    if (quantity < 1) return removeItem(productId)
    await api(`cart/${productId}`, { method: 'PUT', body: JSON.stringify({ quantity }) })
    await refreshCart()
  }

  async function removeItem(productId: string) {
    await api(`cart/${productId}`, { method: 'DELETE' })
    await refreshCart()
  }

  async function checkout() {
    const data = await api<{ order: Order }>('checkout', {
      method: 'POST', body: JSON.stringify({ card_last4: '4242', address: '123 Demo Street' }),
    })
    setOrders((current) => [data.order, ...current])
    setCart([])
    setCartOpen(false)
    setMessage(`Demo order ${data.order.id.slice(0, 14)} completed`)
    location.hash = '#/orders'
  }

  return (
    <div className="app-shell">
      <div className="security-strip"><ShieldCheck size={15} /> Protected shopping environment powered by WADS <span>Fictional catalog · Safe demo checkout</span></div>
      <header className="topbar">
        <a className="brand" href="#/" aria-label="Northstar Market home"><span className="brand-mark"><ShieldCheck /></span><span>Northstar<small>MARKET</small></span></a>
        <form className="search" onSubmit={(event) => void searchProducts(event)}>
          <Search size={19} />
          <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search products, categories, or security gear" aria-label="Search products" />
          {query && <button type="button" className="clear-search" onClick={() => { setQuery(''); setSubmittedQuery(''); void loadProducts('', category) }} aria-label="Clear search"><X size={17} /></button>}
          <button className="search-button">Search</button>
        </form>
        <button className="mobile-menu" onClick={() => setMenuOpen(!menuOpen)} aria-label="Toggle menu"><Menu /></button>
        <nav className={menuOpen ? 'open' : ''}>
          <a href="#/login"><UserRound size={19} /><span><small>{user ? 'Hello,' : 'Demo account'}</small>{user ? user.name.split(' ')[0] : 'Sign in'}</span></a>
          <a href="#/orders"><PackageCheck size={19} /><span><small>Track demo</small>Orders</span></a>
          <button className="cart-button" onClick={() => setCartOpen(true)}><ShoppingCart size={21} /><span>Cart</span><b>{cartCount}</b></button>
        </nav>
      </header>
      <div className="category-bar">
        {categories.map((item) => <button key={item} className={category === item ? 'active' : ''} onClick={() => void selectCategory(item)}>{item}</button>)}
      </div>

      <main>
        <div className="notice"><LockKeyhole size={16} /><span>{message}</span></div>
        {route === '' && <Home products={products} featured={featured} loading={loading} submittedQuery={submittedQuery} category={category} onAdd={addToCart} onReset={() => { setQuery(''); setSubmittedQuery(''); setCategory('All'); void loadProducts('', 'All') }} />}
        {route === 'login' && <Login user={user} onLogin={login} onRegister={register} onLogout={logout} />}
        {route === 'profile' && <Profile user={user} />}
        {route === 'cart' && <Cart items={cart} onQuantity={updateQuantity} onRemove={removeItem} onCheckout={checkout} />}
        {route === 'orders' && <Orders orders={orders} user={user} />}
        {route === 'admin' && <Admin />}
        {selected && <ProductDetail product={selected} onAdd={addToCart} />}
      </main>
      <Footer />
      <CartDrawer open={cartOpen} items={cart} onClose={() => setCartOpen(false)} onQuantity={updateQuantity} onRemove={removeItem} onCheckout={checkout} />
    </div>
  )
}

function Home({ products, featured, loading, submittedQuery, category, onAdd, onReset }: { products: Product[]; featured: Product[]; loading: boolean; submittedQuery: string; category: string; onAdd: (product: Product) => Promise<void>; onReset: () => void }) {
  return <>
    <section className="hero">
      <div className="hero-copy"><div className="eyebrow"><Sparkles size={15} /> Secure shopping, beautifully simulated</div><h1>Shop smarter.<br /><em>Test security harder.</em></h1><p>Explore a rich fictional storefront designed for realistic WADS traffic, detection, and response demonstrations.</p><div className="hero-actions"><a className="primary-action" href="#catalog">Explore catalog <ArrowRight size={18} /></a><a className="secondary-action" href="#/login"><LockKeyhole size={17} /> Use demo account</a></div><div className="trust-row"><span><Check /> 24 curated products</span><span><Check /> Safe simulated checkout</span><span><Check /> WADS protected</span></div></div>
      <div className="hero-visual"><div className="visual-card main"><img src="assets/category-security.svg" alt="Security key illustration" /><span className="deal-pill">Featured security gear</span><strong>KeyShield Hardware Key</strong><small>Demo protection for demo accounts</small></div><div className="float-card rating"><Star fill="currentColor" /> 4.8 customer rating</div><div className="float-card protected"><ShieldCheck /> Live WADS protection</div></div>
    </section>

    {featured.length > 0 && !submittedQuery && category === 'All' && <section className="section-block"><SectionHeading eyebrow="Editor’s picks" title="Featured for your demo" detail="Popular fictional products chosen to create varied, realistic shopping traffic." /><div className="featured-grid">{featured.map((product) => <ProductCard key={product.id} product={product} onAdd={onAdd} compact />)}</div></section>}

    <section className="section-block" id="catalog"><SectionHeading eyebrow={category === 'All' ? 'Fresh arrivals' : category} title={submittedQuery ? `Results for “${submittedQuery}”` : category === 'All' ? 'Explore the complete catalog' : `Shop ${category}`} detail={`${products.length} fictional product${products.length === 1 ? '' : 's'} available for safe testing.`} />
      {loading ? <div className="loading-grid">{Array.from({ length: 8 }, (_, index) => <div className="skeleton" key={index} />)}</div> : products.length ? <div className="product-grid">{products.map((product) => <ProductCard key={product.id} product={product} onAdd={onAdd} />)}</div> : <div className="empty-state"><div><Search /></div><h2>No products found</h2><p>We couldn’t find anything matching <strong>{submittedQuery || category}</strong>. Your search was handled safely and never rendered as HTML.</p><button onClick={onReset}>View all products</button></div>}
    </section>
  </>
}

function SectionHeading({ eyebrow, title, detail }: { eyebrow: string; title: string; detail: string }) {
  return <div className="section-heading"><div><span>{eyebrow}</span><h2>{title}</h2><p>{detail}</p></div></div>
}

function ProductCard({ product, onAdd, compact = false }: { product: Product; onAdd: (product: Product) => Promise<void>; compact?: boolean }) {
  return <article className={`product-card ${compact ? 'compact' : ''}`}>
    <a className="product-image" href={`#/product/${product.id}`}><img src={product.image} alt={`${product.title} placeholder`} /><span className="discount">-{product.discount}%</span>{product.featured && <span className="featured-badge">Featured</span>}</a>
    <div className="product-body"><p className="category-label">{product.category}</p><a href={`#/product/${product.id}`}><h3>{product.title}</h3></a><div className="rating"><Star size={15} fill="currentColor" /><strong>{product.rating.toFixed(1)}</strong><span>demo rating</span></div><p className="description">{product.description}</p><div className="stock"><span />{product.stock_status}</div><div className="price-row"><div><strong>${product.price.toFixed(2)}</strong><del>${product.old_price.toFixed(2)}</del></div><button onClick={() => void onAdd(product)} aria-label={`Add ${product.title} to cart`}><ShoppingBag size={18} /> Add</button></div></div>
  </article>
}

function ProductDetail({ product, onAdd }: { product: Product; onAdd: (product: Product) => Promise<void> }) {
  return <section className="detail"><a className="back-link" href="#/"><ChevronLeft size={17} /> Back to catalog</a><div className="detail-layout"><div className="detail-image"><img src={product.image} alt={`${product.title} placeholder`} /><span className="discount">Save {product.discount}%</span></div><div className="detail-copy"><p className="category-label">{product.category}</p><h1>{product.title}</h1><div className="rating"><Star size={17} fill="currentColor" /><strong>{product.rating}</strong><span>Verified fictional reviews</span></div><p className="detail-description">{product.description}</p><div className="tags">{product.tags.map((tag) => <span key={tag}>{tag}</span>)}</div><div className="detail-price"><strong>${product.price.toFixed(2)}</strong><del>${product.old_price.toFixed(2)}</del><span>You save ${(product.old_price - product.price).toFixed(2)}</span></div><p className="stock"><span />{product.stock_status}</p><button className="wide-action" onClick={() => void onAdd(product)}><ShoppingCart size={19} /> Add to demo cart</button><div className="assurances"><span><ShieldCheck /> WADS protected request</span><span><PackageCheck /> Fictional fulfillment</span></div></div></div></section>
}

function Login({ user, onLogin, onRegister, onLogout }: { user: User | null; onLogin: (email: string, password: string) => Promise<void>; onRegister: (name: string, email: string, password: string) => Promise<void>; onLogout: () => void }) {
  const [mode, setMode] = useState<'login' | 'register'>('login')
  const [email, setEmail] = useState('alex@example.test')
  const [password, setPassword] = useState('demo-password')
  const [name, setName] = useState('New Demo User')
  const [error, setError] = useState('')
  const submit = async (event: React.FormEvent) => { event.preventDefault(); setError(''); try { if (mode === 'login') await onLogin(email, password); else await onRegister(name, email, password) } catch (caught) { setError(caught instanceof Error && caught.message === 'invalid_credentials' ? 'Those demo credentials did not match. Try again—or repeat failures to demonstrate WADS detection.' : 'The request could not be completed.') } }
  if (user) return <section className="auth-shell"><div className="signed-in"><div className="auth-icon"><UserRound /></div><p>Signed in securely</p><h1>{user.name}</h1><span>{user.email}</span><div className="signed-actions"><a href="#/">Continue shopping</a><button onClick={onLogout}>Sign out</button></div></div></section>
  return <section className="auth-shell"><div className="auth-story"><ShieldCheck /><span>WADS DEMO ACCOUNT</span><h1>Realistic authentication traffic. Completely fictional identity.</h1><p>Use the provided account for shopping, or intentionally enter a wrong password to demonstrate brute-force detection.</p><div><Check /> No real payment or personal data</div><div><Check /> Failed logins remain observable by WADS</div><div><Check /> Safe React text rendering throughout</div></div><form className="auth-form" onSubmit={(event) => void submit(event)}><div className="auth-tabs"><button type="button" className={mode === 'login' ? 'active' : ''} onClick={() => setMode('login')}>Sign in</button><button type="button" className={mode === 'register' ? 'active' : ''} onClick={() => setMode('register')}>Register</button></div><h2>{mode === 'login' ? 'Welcome back' : 'Create a demo account'}</h2><p>{mode === 'login' ? 'Enter the demo credentials below.' : 'Use only fictional information.'}</p>{mode === 'register' && <label>Display name<input value={name} onChange={(event) => setName(event.target.value)} minLength={2} /></label>}<label>Email address<input value={email} onChange={(event) => setEmail(event.target.value)} type="email" /></label><label>Password<input value={password} onChange={(event) => setPassword(event.target.value)} type="password" minLength={8} /></label>{error && <div className="form-error">{error}</div>}<button className="wide-action">{mode === 'login' ? 'Sign in to demo shop' : 'Create demo account'} <ArrowRight size={18} /></button>{mode === 'login' && <div className="credential-hint"><strong>Demo access</strong><span>alex@example.test</span><span>demo-password</span></div>}</form></section>
}

function Profile({ user }: { user: User | null }) { return <section className="simple-panel"><h1>Profile</h1><p>{user ? `${user.name} · ${user.email}` : 'Sign in to view your demo profile.'}</p></section> }

function Cart({ items, onQuantity, onRemove, onCheckout }: { items: CartItem[]; onQuantity: (id: string, quantity: number) => Promise<void>; onRemove: (id: string) => Promise<void>; onCheckout: () => Promise<void> }) {
  return <section className="simple-panel"><h1>Your demo cart</h1><CartContents items={items} onQuantity={onQuantity} onRemove={onRemove} onCheckout={onCheckout} /></section>
}

function CartContents({ items, onQuantity, onRemove, onCheckout }: { items: CartItem[]; onQuantity: (id: string, quantity: number) => Promise<void>; onRemove: (id: string) => Promise<void>; onCheckout: () => Promise<void> }) {
  const total = items.reduce((sum, item) => sum + item.price * item.quantity, 0)
  if (!items.length) return <div className="cart-empty"><ShoppingBag /><h3>Your cart is waiting</h3><p>Add a fictional product to start a realistic checkout flow.</p><a href="#/">Browse products</a></div>
  return <><div className="cart-items">{items.map((item) => <div className="cart-item" key={item.product_id}><img src={item.image || 'assets/category-accessories.svg'} alt="" /><div className="cart-item-copy"><strong>{item.title}</strong><span>${item.price.toFixed(2)} each</span><div className="quantity"><button onClick={() => void onQuantity(item.product_id, item.quantity - 1)} aria-label="Decrease quantity"><ChevronLeft size={16} /></button><b>{item.quantity}</b><button onClick={() => void onQuantity(item.product_id, item.quantity + 1)} disabled={item.quantity >= 10} aria-label="Increase quantity"><ChevronRight size={16} /></button></div></div><div className="cart-item-end"><strong>${(item.price * item.quantity).toFixed(2)}</strong><button onClick={() => void onRemove(item.product_id)} aria-label={`Remove ${item.title}`}><Trash2 size={17} /></button></div></div>)}</div><div className="cart-summary"><div><span>Subtotal</span><strong>${total.toFixed(2)}</strong></div><small>Taxes and shipping are fictional and included.</small><button className="wide-action" onClick={() => void onCheckout()}><LockKeyhole size={18} /> Simulate secure checkout</button></div></>
}

function CartDrawer({ open, items, onClose, onQuantity, onRemove, onCheckout }: { open: boolean; items: CartItem[]; onClose: () => void; onQuantity: (id: string, quantity: number) => Promise<void>; onRemove: (id: string) => Promise<void>; onCheckout: () => Promise<void> }) {
  return <div className={`drawer-layer ${open ? 'open' : ''}`} aria-hidden={!open}><button className="drawer-backdrop" onClick={onClose} aria-label="Close cart" /><aside className="cart-drawer"><header><div><span>Your shopping cart</span><h2>{items.reduce((sum, item) => sum + item.quantity, 0)} demo items</h2></div><button onClick={onClose}><X /></button></header><CartContents items={items} onQuantity={onQuantity} onRemove={onRemove} onCheckout={onCheckout} /></aside></div>
}

function Orders({ orders, user }: { orders: Order[]; user: User | null }) {
  return <section className="simple-panel"><h1>Demo orders</h1>{!user ? <p>Sign in to view simulated orders.</p> : orders.length ? <div className="order-list">{orders.map((order) => <article key={order.id}><PackageCheck /><div><strong>{order.id}</strong><span>{new Date(order.created_at).toLocaleString()} · {order.items.length} items</span></div><b>${order.total.toFixed(2)}</b><em>{order.status}</em></article>)}</div> : <div className="cart-empty"><PackageCheck /><h3>No demo orders yet</h3><p>Your simulated checkouts will appear here.</p></div>}</section>
}

function Admin() { const [data, setData] = useState<unknown>(null); useEffect(() => { void api('admin').then(setData).catch((error) => setData({ error: error.message })) }, []); return <section className="simple-panel"><h1>Demo administration</h1><pre>{JSON.stringify(data, null, 2)}</pre></section> }

function Footer() { return <footer><div><a className="brand footer-brand" href="#/"><span className="brand-mark"><ShieldCheck /></span><span>Northstar<small>MARKET</small></span></a><p>A fictional commerce experience built exclusively for WADS cybersecurity demonstrations.</p></div><div><strong>Explore</strong><a href="#/">Catalog</a><a href="#/orders">Orders</a><a href="#/login">Demo account</a></div><div><strong>Testing</strong><span>Safe search payloads</span><span>Authentication flows</span><span>Cart and checkout traffic</span></div><div className="footer-security"><ShieldCheck /><strong>Protected by WADS</strong><span>Observe. Detect. Respond.</span></div><small className="copyright">© 2026 Northstar Market. All names, products, reviews, and transactions are fictional.</small></footer> }

createRoot(document.getElementById('root')!).render(<App />)
