# Ignite Gym (`gym`)

App mobile de estudo (Rocketseat Ignite) de academia: cadastro/login,
listagem de exercícios por grupo muscular, detalhes do exercício, histórico
de treinos e perfil com foto. Consome uma API HTTP externa (não incluída
neste repo) configurada em `src/services/api.ts`
(`baseURL: http://localhost:3333` — ajuste para o endereço da sua API;
em aparelho físico, `localhost` aponta para o próprio aparelho).

## Stack

- Expo SDK 58 / React Native 0.88 / React 19 / TypeScript 5.9
- React Navigation 7 (native-stack + bottom-tabs)
- NativeBase 3.4 (tema em `src/theme`) — biblioteca descontinuada upstream,
  mantida aqui por ser a base visual do projeto de estudo
- react-hook-form 7 + yup 1 (`@hookform/resolvers`) nos formulários
- axios 1, AsyncStorage 2 (sessão/usuário), `expo-image-picker` +
  `expo-file-system` (foto de perfil), fonte Roboto
- Aliases (`@components`, `@screens`, `@services`, `@hooks`, `@contexts`,
  `@routes`, `@dtos`, `@storage`, `@utils`, `@assets`) via
  `babel-plugin-module-resolver` + `paths` no `tsconfig.json`;
  SVG via `react-native-svg-transformer` (`metro.config.js`)

## Como rodar

Pré-requisitos: Node.js atual (validado com Node 24), Expo Go ou emulador,
e a API do Ignite Gym rodando no endereço de `src/services/api.ts`.

```bash
npm install
npm start          # QR code para o Expo Go
npm run android    # ou: npm run ios / npm run web
```

## Scripts

| Script | O que faz |
| --- | --- |
| `npm start` | Servidor de desenvolvimento do Expo |
| `npm run android` / `ios` / `web` | Inicia mirando a plataforma |
| `npm run typecheck` | `tsc --noEmit` |

## Estrutura

```
App.tsx                  # NativeBaseProvider, fontes, AuthContextProvider, rotas
src/
  routes/                # auth.routes (login/cadastro) e app.routes (tabs)
  screens/               # SignIn, SignUp, Home, Exercise, History, Profile
  components/            # ExerciseCard, Group, HomeHeader, Input, Button...
  contexts/              # AuthContext (sessão)
  hooks/                 # useAuth
  services/              # api.ts (axios + interceptors de token/refresh)
  storage/               # usuário e token no AsyncStorage
  dtos/                  # tipos de transferência (usuário, exercício, histórico)
  theme/ utils/ assets/ @types/
```

## Status

Projeto de estudo, atualizado em 2026-12-21: Expo SDK 46 → 58
(RN 0.88, React 19, Navigation 7, yup 1, axios 1), com ajustes decorrentes
(ImagePicker `assets[0]`/`canceled`, `FlatList`/`SectionList` do
react-native no lugar dos do NativeBase, tipagem dos formulários).
Validado com `npm run typecheck` e `npx expo export --platform android`.
Lockfile atual: `package-lock.json` (npm); `yarn.lock` legado removido.
Sem testes automatizados; sem a API, telas que buscam dados não carregam.
