// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileNotice:
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, version 3 of the License only.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package internal

// PlatformInterface define as operações específicas de cada sistema operacional.
// Cada plataforma implementa essa interface no seu próprio arquivo:
//   - interface_linux.go   (build tag: linux)
//   - interface_windows.go (build tag: windows)
//   - interface_darwin.go  (build tag: darwin)
type PlatformInterface interface {
	// ProtoICMP retorna a constante de protocolo ICMP para uso em sockets raw.
	ProtoICMP() int

	// SoRcvTimeo retorna a constante SO_RCVTIMEO para uso em setsockopt.
	SoRcvTimeo() int

	// SetSocketOptions aplica opções específicas de plataforma num socket
	// (TTL, MTU Discovery, etc.) usando o file descriptor raw e retorna erros.
	SetSocketOptions(fd uintptr, cfg *AppConfig) error

	// SetTTLOnRawSocket aplica o TTL num socket raw retornado por syscall.Socket.
	// Abstrai a diferença entre Unix (int) e Windows (syscall.Handle) e retorna erros.
	SetTTLOnRawSocket(sock uintptr, ttl int) error

	// ConfigurePinger aplica configurações de SO no pinger ICMP, como
	// SetPrivileged(true) que é necessário no Windows.
	ConfigurePinger(pinger interface{ SetPrivileged(bool) })

	// PrivilegeHint retorna a mensagem de dica sobre privilégios necessários
	// para rodar operações raw socket no SO corrente.
	PrivilegeHint() string
}

// Platform é a implementação ativa para o sistema operacional corrente.
// É inicializada via init() no arquivo de plataforma correspondente.
var Platform PlatformInterface
