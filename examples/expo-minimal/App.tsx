import { useEffect, useState } from 'react'
import { Button, SafeAreaView, StyleSheet, Text, TextInput, View } from 'react-native'
import { auth } from './src/auth'
import { AuthClientError, type PublicUser, type SignInResult } from './src/auth-client'

export default function App() {
  const [user, setUser] = useState<PublicUser | null>(null)
  const [loading, setLoading] = useState(true)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [challenge, setChallenge] = useState<string | null>(null)
  const [code, setCode] = useState('')
  const [repos, setRepos] = useState<string[] | null>(null)
  const [message, setMessage] = useState('')

  // A stored token survives restarts: ask the server whether it is still good.
  useEffect(() => {
    auth
      .session()
      .then((session) => setUser(session?.user ?? null))
      .catch(() => setUser(null))
      .finally(() => setLoading(false))
  }, [])

  /** Runs an action and shows its error code instead of throwing. */
  async function run(action: () => Promise<void>) {
    setMessage('')
    try {
      await action()
    } catch (error) {
      setMessage(error instanceof AuthClientError ? error.code : String(error))
    }
  }

  function signedIn(result: SignInResult) {
    if (result.status === 'two-factor') setChallenge(result.challenge)
    else setUser(result.user)
  }

  if (loading) return <Text style={styles.screen}>Loading…</Text>

  if (challenge) {
    return (
      <SafeAreaView style={styles.screen}>
        <Text style={styles.title}>Two-step sign-in</Text>
        <TextInput style={styles.input} value={code} onChangeText={setCode} keyboardType="number-pad" placeholder="123456" />
        <Button
          title="Verify"
          onPress={() =>
            run(async () => {
              setUser(await auth.verifyTwoFactor({ challenge, code }))
              setChallenge(null)
            })
          }
        />
        <Text>{message}</Text>
      </SafeAreaView>
    )
  }

  if (!user) {
    return (
      <SafeAreaView style={styles.screen}>
        <Text style={styles.title}>Sign in</Text>
        <TextInput style={styles.input} value={email} onChangeText={setEmail} autoCapitalize="none" keyboardType="email-address" placeholder="Email" />
        <TextInput style={styles.input} value={password} onChangeText={setPassword} secureTextEntry placeholder="Password (10+ characters)" />
        <Button title="Sign in" onPress={() => run(async () => signedIn(await auth.signInEmail({ email, password })))} />
        <Button
          title="Create account"
          onPress={() =>
            run(async () => {
              await auth.signUp({ email, password })
              setMessage('Open the verification link from the server log, then sign in.')
            })
          }
        />
        <Button title="Sign in with GitHub" onPress={() => run(async () => signedIn(await auth.signInWithProvider('github')))} />
        <Text>{message}</Text>
      </SafeAreaView>
    )
  }

  return (
    <SafeAreaView style={styles.screen}>
      <Text style={styles.title}>Hello {user.email}</Text>
      <View style={styles.row}>
        <Button
          title="Link GitHub"
          onPress={() =>
            run(async () => {
              const account = await auth.linkProvider('github', ['repo'])
              setMessage(`Linked ${account.provider}`)
            })
          }
        />
        <Button title="My repositories" onPress={() => run(async () => setRepos(await auth.api<string[]>('/api/repos')))} />
      </View>
      {repos?.map((repo) => <Text key={repo}>{repo}</Text>)}
      <Button title="Sign out" onPress={() => run(async () => {
        await auth.signOut()
        setUser(null)
        setRepos(null)
      })} />
      <Text>{message}</Text>
    </SafeAreaView>
  )
}

const styles = StyleSheet.create({
  screen: { flex: 1, padding: 24, gap: 12, justifyContent: 'center' },
  title: { fontSize: 22, fontWeight: '600' },
  input: { borderWidth: 1, borderColor: '#999', borderRadius: 6, padding: 10 },
  row: { flexDirection: 'row', gap: 12 },
})
