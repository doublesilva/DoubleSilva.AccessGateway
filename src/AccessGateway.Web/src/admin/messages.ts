import type { AdminError, ProvisioningState, UserStatus } from '../api/admin';

/** Textos exibidos ao administrador. Sem detalhes técnicos, sem dados pessoais, sem afirmar liberação imediata de acesso. */

export const STATUS_LABEL: Record<UserStatus, string> = { Pending: 'Pendente', Active: 'Ativo', Disabled: 'Desativado' };

export const INVITATION_LABEL: Record<string, string> = { Pending: 'Pendente', Consumed: 'Utilizado', Expired: 'Expirado', Revoked: 'Revogado' };

export const AUDIT_OPERATION: Record<string, string> = {
  CreateUser: 'Cadastro de usuário',
  UpdateUser: 'Edição de usuário',
  ActivateUser: 'Ativação de usuário',
  DisableUser: 'Desativação de usuário',
  CreateInvitation: 'Criação de convite',
  AcceptInvitation: 'Aceitação de convite',
  SetPassword: 'Definição de senha inicial',
  RevokeInvitation: 'Revogação de convite',
};

export const AUDIT_RESULT: Record<string, { label: string; tone: 'success' | 'neutral' | 'warning' | 'danger' | 'info' }> = {
  Succeeded: { label: 'Concluída', tone: 'success' },
  NoChanges: { label: 'Sem alteração', tone: 'neutral' },
  ValidationRejected: { label: 'Dados recusados', tone: 'warning' },
  Conflict: { label: 'Conflito', tone: 'warning' },
  VersionConflict: { label: 'Conflito de versão', tone: 'warning' },
  NotFound: { label: 'Não encontrado', tone: 'neutral' },
  Failed: { label: 'Falhou', tone: 'danger' },
  OutcomeUnknown: { label: 'Resultado desconhecido', tone: 'danger' },
};

/** Tipo conhecido ⇒ português; desconhecido ⇒ o valor original, sem tradução inventada. */
export const auditOperationLabel = (op: string): string => AUDIT_OPERATION[op] ?? op;

export const auditResultLabel = (r: string): string => AUDIT_RESULT[r]?.label ?? r;

export const STATUS_HELP: Record<UserStatus, string> = {
  Pending: 'Cadastro ainda não ativado.',
  Active: 'Ativação registrada pelo administrador.',
  Disabled: 'Desativação registrada pelo administrador.',
};

export const SYNC_LABEL: Record<ProvisioningState, string> = {
  NotProvisioned: 'Não provisionado',
  Pending: 'Pendente',
  Processing: 'Em processamento',
  Synchronized: 'Sincronizado',
  OutOfSync: 'Desatualizado',
  Failed: 'Falhou',
  ReconciliationRequired: 'Requer reconciliação',
};

export const SYNC_HELP: Record<ProvisioningState, string> = {
  NotProvisioned: 'Ainda não há operação de sincronização com o diretório para esta identidade.',
  Pending: 'A sincronização com o diretório está na fila de processamento.',
  Processing: 'O diretório está sendo atualizado agora.',
  Synchronized: 'O diretório reflete a versão atual desta identidade.',
  OutOfSync: 'O diretório ainda reflete uma versão anterior desta identidade.',
  Failed: 'A última sincronização falhou. A equipe técnica precisa verificar.',
  ReconciliationRequired: 'Não se sabe se a última alteração chegou ao diretório. Requer verificação da equipe técnica.',
};

export const PENDING_STEP_TEXT: Record<string, string> = {
  invitation: 'O vínculo do cadastro com o convite não foi confirmado.',
  directoryAccount: 'A conta ainda não foi criada no diretório.',
  initialPassword: 'O convidado ainda não definiu a senha inicial.',
  initialPasswordReconciliation: 'A definição da senha inicial precisa de verificação pela equipe técnica.',
};

export function pendingStepText(step: string): string {
  return PENDING_STEP_TEXT[step] ?? 'Há uma etapa pendente do convite.';
}

export const FIELD_LABEL: Record<string, string> = { Username: 'nome de usuário', FullName: 'nome completo', Email: 'e-mail', Cpf: 'CPF', Phone: 'telefone' };

export function fieldList(fields: string[]): string {
  const names = fields.map((f) => FIELD_LABEL[f] ?? 'um campo');
  return names.length === 0 ? '' : names.join(', ');
}

export function errorText(e: AdminError): { title: string; text: string } {
  switch (e.kind) {
    case 'unauthenticated': return { title: 'Sessão expirada.', text: 'Entre novamente para continuar.' };
    case 'forbidden': return { title: 'Acesso negado.', text: 'Sua conta não tem permissão para esta operação.' };
    case 'not-found': return { title: 'Não encontrado.', text: 'Este cadastro não existe mais ou o endereço está incorreto.' };
    case 'csrf': return { title: 'Requisição recusada.', text: 'Recarregue a página e tente novamente.' };
    case 'validation': return { title: 'Confira os dados.', text: e.fields.length ? `Revise: ${fieldList(e.fields)}.` : 'Alguns dados não foram aceitos.' };
    case 'conflict': return { title: 'Dados já em uso.', text: e.fields.length ? `Já existe um cadastro com o mesmo ${fieldList(e.fields)}.` : 'Já existe um cadastro com estes dados.' };
    case 'version-conflict': return { title: 'O cadastro foi alterado por outra pessoa.', text: 'Nada foi sobrescrito. Recarregue os dados atuais antes de alterar novamente.' };
    case 'invalid-transition': return { title: 'Transição não permitida.', text: 'O status atual não permite esta ação.' };
    case 'self-disable': return { title: 'Você não pode desativar a própria conta.', text: 'Peça a outro administrador. Nada foi alterado.' };
    case 'activation-not-ready': return { title: 'O cadastro ainda não está pronto para ativação.', text: 'Há etapas pendentes do convite. Nada foi alterado.' };
    case 'idempotency-key-conflict': return { title: 'Cadastro anterior com outro conteúdo.', text: 'Uma tentativa anterior com esta chave pode ter sido concluída com dados diferentes. Consulte a lista de usuários antes de repetir.' };
    case 'invalid-validity': return { title: 'Validade fora da faixa.', text: 'Informe uma validade em horas dentro da faixa permitida (1 a 168).' };
    case 'invitation-already-pending': return { title: 'Já existe um convite ativo para este e-mail.', text: 'Revogue o convite pendente antes de emitir outro, ou aguarde a expiração.' };
    case 'invitation-limit-reached': return { title: 'Limite de convites atingido.', text: 'Já foram criados cinco convites para este e-mail nas últimas 24 horas. Tente novamente mais tarde.' };
    case 'invitation-expired': return { title: 'O convite já expirou.', text: 'Convites expirados não podem ser revogados; emita um novo, se necessário.' };
    case 'invitation-consumed': return { title: 'O convite já foi utilizado.', text: 'Convites utilizados não podem ser revogados.' };
    case 'rate-limited': return { title: 'Muitas requisições.', text: 'Aguarde um pouco antes de tentar novamente.' };
    case 'outcome-unknown': return { title: 'Resultado desconhecido.', text: 'Não foi possível confirmar se a operação foi aplicada. Consulte os dados antes de repetir.' };
    case 'unavailable': return { title: 'Serviço temporariamente indisponível.', text: 'Nada foi alterado. Tente novamente em instantes.' };
    case 'network': return { title: 'Falha de comunicação.', text: 'Não foi possível falar com o servidor. Verifique a conexão.' };
    default: return { title: 'Não foi possível concluir.', text: 'Tente novamente. Se persistir, procure a equipe técnica.' };
  }
}
