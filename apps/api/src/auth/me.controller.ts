import { Controller, Get, Req } from '@nestjs/common';
import type { Request } from 'express';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { type Permission, permissionsOf } from '@verax/shared';
import { AllowWithoutMfa, AllowWithTemporaryPassword, Authenticated } from './decorators.js';

/** Identidade da sessão atual, usada pelo painel para montar menus e decidir o fluxo de MFA. */
@Controller('me')
export class MeController {
  @Get()
  @Authenticated()
  @AllowWithoutMfa()
  @AllowWithTemporaryPassword()
  me(
    @Req() request: Request,
  ): Omit<RequestAuth, 'sessionId' | 'staffAsCustomer' | 'consoleMfa'> & { permissions: Permission[] } {
    // A visão de cliente da equipe (`staffAsCustomer`) é só do servidor: o painel recebe o mesmo que o cliente. A marca
    // da sessão do console (`consoleMfa`) também: o painel vê o MFA cumprido e nenhuma troca de senha pendente.
    const {
      sessionId: _sessionId,
      staffAsCustomer: _staffAsCustomer,
      consoleMfa: _consoleMfa,
      ...identity
    } = request.auth as RequestAuth;
    // As permissões vão junto para o painel esconder o que não cabe; quem decide é sempre a API.
    return { ...identity, permissions: permissionsOf(identity.role) };
  }
}
