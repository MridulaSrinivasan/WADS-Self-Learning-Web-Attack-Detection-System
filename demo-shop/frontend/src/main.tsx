import { Search, ShoppingCart, ShieldCheck, UserRound } from 'lucide-react'
import React, { useEffect, useMemo, useState } from 'react'
import { createRoot } from 'react-dom/client'
import './styles.css'

type Product = {
  id: string
  title: string
  brand: string
  category: string
  price: number
  rating: number
  image: string
  description: string
}

type User = { id: string; name: string; email: string; role: string }
type CartItem = { product_id: string; title: string; price: number; quantity: number }
type Order = { id: string; created_at: string; total: number; status: string; items: CartItem[] }

const api = async <T,>(path: string, options: RequestInit = {}): Promise<T> => {
  const token = localStorage.getItem('demoShopToken')
  const headers = new Headers(options.headers)
  headers.set('Content-Type', 'application/json')
  if (token) headers.set('Authorization', `Bearer ${token}`)
  const response = await fetch(`api/${path.replace(/^\/+/, '')}`, { ...options, headers })
  const data = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(data.detail?.error || data.error || 'request_failed')
  return data as T
}

function App() {
  const [route, setRoute] = useState(location.hash.replace(/^#\/?/, '') || '')
  const [products, setProducts] = useState<Product[]>([])
  const [query, setQuery] = useState('')
  const [user, setUser] = useState<User | null>(null)
  const [cart, setCart] = useState<CartItem[]>([])
  const [orders, setOrders] = useState<Order[]>([])
  const [message, setMessage] = useState('Ready')

  useEffect(() => {
    const update = () => setRoute(location.hash.replace(/^#\/?/, '') || '')
    window.addEventListener('hashchange', update)
    return () => window.removeEventListener('hashchange', update)
  }, [])

  useEffect(() => {
    void api<{ items: Product[] }>('products').then((data) => setProducts(data.items))
    if (localStorage.getItem('demoShopToken')) {
      void api<{ user: User }>('profile').then((data) => setUser(data.user)).catch(() => localStorage.removeItem('demoShopToken'))
      void refreshCart()
      void refreshOrders()
    }
  }, [])

  const selected = useMemo(() => products.find((product) => route === `product/${product.id}`), [products, route])

  async function refreshCart() {
    const data = await api<{ items: CartItem[] }>('cart')
    setCart(data.items)
  }

  async function refreshOrders() {
    const data = await api<{ items: Order[] }>('orders')
    setOrders(data.items)
  }

  async function searchProducts(value = query) {
    setQuery(value)
    const data = await api<{ items: Product[]; message: string }>(`products/search?q=${encodeURIComponent(value)}`)
    setProducts(data.items)
    setMessage(data.message)
  }

  async function login(email: string, password: string) {
    const data = await api<{ token: string; user: User }>('login', { method: 'POST', body: JSON.stringify({ email, password }) })
    localStorage.setItem('demoShopToken', data.token)
    setUser(data.user)
    setMessage(`Signed in as ${data.user.name}`)
    await refreshCart()
    await refreshOrders()
  }

  async function register(name: string, email: string, password: string) {
    const data = await api<{ token: string; user: User }>('register', { method: 'POST', body: JSON.stringify({ name, email, password }) })
    localStorage.setItem('demoShopToken', data.token)
    setUser(data.user)
    setMessage(`Registered ${data.user.name}`)
  }

  async function addToCart(product: Product) {
    await api('cart', { method: 'POST', body: JSON.stringify({ product_id: product.id, quantity: 1 }) })
    await refreshCart()
    setMessage(`${product.title} added to cart`)
  }

  async function checkout() {
    const data = await api<{ order: Order }>('checkout', { method: 'POST', body: JSON.stringify({ card_last4: '4242', address: '123 Demo Street' }) })
    setOrders((current) => [data.order, ...current])
    setCart([])
    setMessage(`Order ${data.order.id.slice(0, 12)} simulated`)
  }

  return (
    <div>
      <header className="topbar">
        <a className="brand" href="#/"><ShieldCheck /> demo-shop</a>
        <form className="search" onSubmit={(event) => { event.preventDefault(); void searchProducts() }}>
          <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search demo products" />
          <button><Search size={18} /> Search</button>
        </form>
        <nav>
          <a href="#/login"><UserRound size={18} /> {user ? user.name : 'Sign in'}</a>
          <a href="#/cart"><ShoppingCart size={18} /> Cart {cart.length}</a>
          <a href="#/orders">Orders</a>
          <a href="#/admin">Admin</a>
        </nav>
      </header>
      <main>
        <div className="notice">{message}</div>
        {route === '' ? <Home products={products} onAdd={addToCart} /> : null}
        {route === 'login' ? <Login onLogin={login} onRegister={register} /> : null}
        {route === 'profile' ? <Profile user={user} /> : null}
        {route === 'cart' ? <Cart items={cart} onCheckout={checkout} /> : null}
        {route === 'orders' ? <Orders orders={orders} /> : null}
        {route === 'admin' ? <Admin /> : null}
        {selected ? <ProductDetail product={selected} onAdd={addToCart} /> : null}
      </main>
    </div>
  )
}

function Home({ products, onAdd }: { products: Product[]; onAdd: (product: Product) => Promise<void> }) {
  return (
    <>
      <section className="hero">
        <div>
          <p>Protected upstream demo</p>
          <h1>Amazon-style shopping flows for WADS testing</h1>
          <span>Fake products, fake users, fake payments. Real traffic for detection.</span>
        </div>
      </section>
      <section className="grid">{products.map((product) => <ProductCard key={product.id} product={product} onAdd={onAdd} />)}</section>
    </>
  )
}

function ProductCard({ product, onAdd }: { product: Product; onAdd: (product: Product) => Promise<void> }) {
  return (
    <article className="card">
      <a href={`#/product/${product.id}`}><img src={product.image} alt="" /></a>
      <p>{product.brand}</p>
      <h2>{product.title}</h2>
      <span>{product.rating.toFixed(1)} stars</span>
      <strong>${product.price.toFixed(2)}</strong>
      <button onClick={() => void onAdd(product)}>Add to cart</button>
    </article>
  )
}

function ProductDetail({ product, onAdd }: { product: Product; onAdd: (product: Product) => Promise<void> }) {
  return (
    <section className="detail">
      <img src={product.image} alt="" />
      <div>
        <p>{product.category}</p>
        <h1>{product.title}</h1>
        <strong>${product.price.toFixed(2)}</strong>
        <p>{product.description}</p>
        <button onClick={() => void onAdd(product)}>Add to cart</button>
      </div>
    </section>
  )
}

function Login({ onLogin, onRegister }: { onLogin: (email: string, password: string) => Promise<void>; onRegister: (name: string, email: string, password: string) => Promise<void> }) {
  const [email, setEmail] = useState('alex@example.test')
  const [password, setPassword] = useState('demo-password')
  const [name, setName] = useState('New Demo User')
  return (
    <section className="forms">
      <form onSubmit={(event) => { event.preventDefault(); void onLogin(email, password) }}>
        <h1>Sign in</h1>
        <input value={email} onChange={(event) => setEmail(event.target.value)} />
        <input value={password} onChange={(event) => setPassword(event.target.value)} type="password" />
        <button>Sign in</button>
      </form>
      <form onSubmit={(event) => { event.preventDefault(); void onRegister(name, email, password) }}>
        <h1>Register</h1>
        <input value={name} onChange={(event) => setName(event.target.value)} />
        <input value={email} onChange={(event) => setEmail(event.target.value)} />
        <input value={password} onChange={(event) => setPassword(event.target.value)} type="password" />
        <button>Create account</button>
      </form>
    </section>
  )
}

function Profile({ user }: { user: User | null }) {
  return <section className="panel"><h1>Profile</h1><pre>{JSON.stringify(user, null, 2)}</pre></section>
}

function Cart({ items, onCheckout }: { items: CartItem[]; onCheckout: () => Promise<void> }) {
  return <section className="panel"><h1>Cart</h1>{items.map((item) => <p key={item.product_id}>{item.quantity} x {item.title} - ${item.price.toFixed(2)}</p>)}<button disabled={!items.length} onClick={() => void onCheckout()}>Simulate checkout</button></section>
}

function Orders({ orders }: { orders: Order[] }) {
  return <section className="panel"><h1>Orders</h1>{orders.map((order) => <p key={order.id}>{order.id} - ${order.total.toFixed(2)} - {order.status}</p>)}</section>
}

function Admin() {
  const [data, setData] = useState<unknown>(null)
  useEffect(() => { void api('admin').then(setData).catch((error) => setData({ error: error.message })) }, [])
  return <section className="panel"><h1>Admin</h1><pre>{JSON.stringify(data, null, 2)}</pre></section>
}

createRoot(document.getElementById('root')!).render(<App />)
