import { type DynamicModule, Module } from '@nestjs/common';
import { APP_FILTER, APP_INTERCEPTOR, APP_PIPE, DiscoveryModule } from '@nestjs/core';
import { LoggerModule } from 'nestjs-pino';
import { AccessReviewsModule } from './access-reviews/access-reviews.module.js';
import { AgentsModule } from './agents/agents.module.js';
import { AlertExceptionsModule } from './alert-exceptions/alert-exceptions.module.js';
import { ScopedExceptionsModule } from './scoped-exceptions/scoped-exceptions.module.js';
import { AuditTrailModule } from './audit-trail/audit-trail.module.js';
import { AuthModule } from './auth/auth.module.js';
import { CasesModule } from './cases/cases.module.js';
import { CloudAccountsModule } from './cloud-accounts/cloud-accounts.module.js';
import { AuditInterceptor } from './common/audit/audit.interceptor.js';
import { RequestContextInterceptor } from './common/context/request-context.interceptor.js';
import { AuditModule } from './common/audit/audit.module.js';
import { type AppConfig, ConfigModule } from './common/config/config.module.js';
import { AllExceptionsFilter } from './common/http/all-exceptions.filter.js';
import { UndeclaredInputInterceptor } from './common/http/undeclared-input.interceptor.js';
import { AppValidationPipe } from './common/http/validation.pipe.js';
import { buildLoggerParams, type LoggerParamsOptions } from './common/logger/logger.options.js';
import { PrismaModule } from './common/prisma/prisma.module.js';
import { DetectionAiModule } from './detection-ai/detection-ai.module.js';
import { DetectionCoverageModule } from './detection-coverage/detection-coverage.module.js';
import { DetectionRulesModule } from './detection-rules/detection-rules.module.js';
import { SharedIntelModule } from './shared-intel/shared-intel.module.js';
import { WafBlocksModule } from './waf-blocks/waf-blocks.module.js';
import { DetectionsModule } from './detections/detections.module.js';
import { EscalationModule } from './escalation/escalation.module.js';
import { ExportModule } from './export/export.module.js';
import { FindingsModule } from './findings/findings.module.js';
import type { RawEventReader } from './findings/raw-events.js';
import { HealthModule } from './health/health.module.js';
import { IncidentsModule } from './incidents/incidents.module.js';
import { AssetsModule } from './inventory/assets.module.js';
import { NotificationsModule } from './notifications/notifications.module.js';
import { PlanModule } from './plan/plan.module.js';
import { PostureModule } from './posture/posture.module.js';
import { RemediationModule } from './remediation/remediation.module.js';
import { ReportsModule } from './reports/reports.module.js';
import { RisksModule } from './risks/risks.module.js';
import { TowerModule } from './tower/tower.module.js';
import { MailModule } from './mail/mail.module.js';
import { ProtectedResourcesModule } from './protected-resources/protected-resources.module.js';
import { TenantsModule } from './tenants/tenants.module.js';
import { UnownedAlertsModule } from './unowned-alerts/unowned-alerts.module.js';
import { UsersModule } from './users/users.module.js';
import { WebLogsModule } from './weblogs/settings/web-logs.module.js';

export interface AppModuleOptions {
  logger?: LoggerParamsOptions;
  /** Evento bruto do detalhe do achado, lido do indexer quando ele está configurado. */
  rawEvents?: RawEventReader;
}

@Module({})
export class AppModule {
  static register(config: AppConfig, options: AppModuleOptions = {}): DynamicModule {
    return {
      module: AppModule,
      imports: [
        ConfigModule.forRoot(config),
        LoggerModule.forRoot(buildLoggerParams(config, options.logger)),
        // Usado pelos meta-testes que percorrem todas as rotas.
        DiscoveryModule,
        PrismaModule,
        AuditModule,
        MailModule,
        AuthModule,
        HealthModule,
        TenantsModule,
        UsersModule,
        CloudAccountsModule,
        WebLogsModule,
        FindingsModule.register(options.rawEvents),
        IncidentsModule,
        DetectionsModule,
        ExportModule,
        DetectionRulesModule,
        DetectionCoverageModule,
        DetectionAiModule,
        SharedIntelModule,
        WafBlocksModule,
        CasesModule,
        PostureModule,
        RemediationModule,
        AssetsModule,
        TowerModule,
        AuditTrailModule,
        UnownedAlertsModule,
        ReportsModule,
        RisksModule,
        ProtectedResourcesModule,
        AlertExceptionsModule,
        AccessReviewsModule,
        ScopedExceptionsModule,
        AgentsModule,
        PlanModule,
        NotificationsModule,
        EscalationModule,
      ],
      providers: [
        { provide: APP_PIPE, useClass: AppValidationPipe },
        // A ordem importa: o contexto da requisição primeiro; a auditoria envolve tudo o que vem depois,
        // inclusive as rejeições do interceptor de entrada não declarada.
        { provide: APP_INTERCEPTOR, useClass: RequestContextInterceptor },
        { provide: APP_INTERCEPTOR, useExisting: AuditInterceptor },
        { provide: APP_INTERCEPTOR, useClass: UndeclaredInputInterceptor },
        { provide: APP_FILTER, useClass: AllExceptionsFilter },
      ],
    };
  }
}
