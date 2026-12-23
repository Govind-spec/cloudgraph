/**
 * Escalation techniques, as data.
 *
 * `reference` holds the identifiers of the same technique in Datadog's pathfinding.cloud catalog
 * (Apache-2.0), so findings can be looked up in an independent source.
 *
 * `ease` estimates how reliably the technique works once its permissions are present: 1 for a
 * single API call, less when it needs a second service, a running workload or good timing.
 */
export interface Technique {
  id: string;
  name: string;
  reference: string[];
  ease: number;
  /** How to stop it, phrased for the person who owns the policy. */
  advice: string;
}

const define = <T extends Record<string, Omit<Technique, 'id'>>>(table: T): { [K in keyof T]: Technique } =>
  Object.fromEntries(Object.entries(table).map(([id, t]) => [id, { id, ...t }])) as { [K in keyof T]: Technique };

export const TECHNIQUES = define({
  'assume-role': {
    name: 'Assume role', reference: ['sts-001'], ease: 1,
    advice: 'Name the exact principals that need the role in its trust policy, and remove everyone else.',
  },
  'assume-role-web-identity': {
    name: 'Assume role with a web identity token', reference: [], ease: 0.95,
    advice: 'Pin the token’s "sub" claim to the exact repository and branch or environment.',
  },
  'put-user-policy': {
    name: 'Add an inline policy to a user', reference: ['iam-007', 'iam-018'], ease: 0.97,
    advice: 'Remove iam:PutUserPolicy, or require a permissions boundary on the target with iam:PermissionsBoundary.',
  },
  'put-role-policy': {
    name: 'Add an inline policy to a role', reference: ['iam-005', 'iam-017', 'iam-021'], ease: 0.97,
    advice: 'Remove iam:PutRolePolicy, or require a permissions boundary on the target with iam:PermissionsBoundary.',
  },
  'attach-user-policy': {
    name: 'Attach a managed policy to a user', reference: ['iam-008', 'iam-015'], ease: 0.97,
    advice: 'Restrict which policies can be attached with the iam:PolicyARN condition key.',
  },
  'attach-role-policy': {
    name: 'Attach a managed policy to a role', reference: ['iam-009', 'iam-014', 'iam-019'], ease: 0.97,
    advice: 'Restrict which policies can be attached with the iam:PolicyARN condition key.',
  },
  'put-group-policy': {
    name: 'Add an inline policy to a group', reference: ['iam-011'], ease: 0.97,
    advice: 'Reserve iam:PutGroupPolicy for the identity administration role.',
  },
  'attach-group-policy': {
    name: 'Attach a managed policy to a group', reference: ['iam-010'], ease: 0.97,
    advice: 'Reserve iam:AttachGroupPolicy for the identity administration role.',
  },
  'add-user-to-group': {
    name: 'Join a more privileged group', reference: ['iam-013'], ease: 0.97,
    advice: 'Scope iam:AddUserToGroup to groups that carry no elevated permissions.',
  },
  'create-policy-version': {
    name: 'Rewrite a managed policy', reference: ['iam-001', 'iam-016', 'iam-020'], ease: 0.97,
    advice: 'Remove iam:CreatePolicyVersion, or scope it to policies that are not attached to the caller.',
  },
  'set-default-policy-version': {
    name: 'Reactivate an old policy version', reference: [], ease: 0.95,
    advice: 'Delete unused policy versions and remove iam:SetDefaultPolicyVersion.',
  },
  'remove-boundary': {
    name: 'Remove a permissions boundary', reference: [], ease: 0.97,
    advice: 'Deny iam:Delete*PermissionsBoundary and iam:Put*PermissionsBoundary inside the boundary itself.',
  },
  'remove-deny': {
    name: 'Lift an explicit Deny', reference: [], ease: 0.97,
    advice: 'Put guardrails in a permissions boundary or an SCP. A Deny in an identity policy lasts only as long as nobody may delete, detach or replace that policy.',
  },
  'tag-principal': {
    name: 'Change the tags of an identity', reference: [], ease: 0.95,
    advice: 'Reserve iam:TagUser and iam:TagRole for the identity administration role wherever policies trust aws:PrincipalTag.',
  },
  'enroll-mfa': {
    name: 'Register an MFA device', reference: [], ease: 0.95,
    advice: 'Require MFA for iam:EnableMFADevice once a user has a device, and register the first one before handing out credentials.',
  },
  'create-principal': {
    name: 'Create a new identity', reference: [], ease: 0.95,
    advice: 'Require a permissions boundary on every role and user created, using the iam:PermissionsBoundary condition key.',
  },
  'create-access-key': {
    name: 'Mint access keys for another user', reference: ['iam-002', 'iam-003'], ease: 0.97,
    advice: 'Scope iam:CreateAccessKey to the caller with arn:aws:iam::*:user/${aws:username}.',
  },
  'set-login-password': {
    name: 'Set another user’s console password', reference: ['iam-004', 'iam-006'], ease: 0.9,
    advice: 'Scope login-profile actions to the caller with arn:aws:iam::*:user/${aws:username}.',
  },
  'update-trust-policy': {
    name: 'Rewrite a role’s trust policy', reference: ['iam-012'], ease: 0.97,
    advice: 'Remove iam:UpdateAssumeRolePolicy or scope it to roles below the caller’s own privilege.',
  },
  'stored-credentials': {
    name: 'Use credentials stored in a resource', reference: [], ease: 0.9,
    advice: 'Replace the stored long-term key with a role, and restrict who can read the secret.',
  },
  'admin-takeover': {
    name: 'Take over an identity as account administrator', reference: [], ease: 0.97,
    advice: 'Remove the path to administrator in the source account.',
  },
  'read-data': {
    name: 'Read sensitive data', reference: [], ease: 1,
    advice: 'Restrict read access to the workloads that need it, by resource ARN.',
  },
  'rewrite-resource-policy': {
    name: 'Open a resource policy, then read', reference: [], ease: 0.9,
    advice: 'Reserve resource policy changes for the deployment role.',
  },
  'passrole-ec2': {
    name: 'Launch an instance with a role', reference: ['ec2-001'], ease: 0.85,
    advice: 'Scope iam:PassRole to the exact instance roles this principal launches.',
  },
  'passrole-ec2-spot': {
    name: 'Request a spot instance with a role', reference: ['ec2-003'], ease: 0.8,
    advice: 'Scope iam:PassRole to the exact instance roles this principal launches.',
  },
  'passrole-lambda': {
    name: 'Create a function with a role', reference: ['lambda-001', 'lambda-002', 'lambda-006'], ease: 0.92,
    advice: 'Scope iam:PassRole to the execution roles this principal deploys, and pin iam:PassedToService.',
  },
  'passrole-ecs': {
    name: 'Run a container task with a role', reference: ['ecs-001', 'ecs-002', 'ecs-003', 'ecs-004', 'ecs-005'], ease: 0.85,
    advice: 'Scope iam:PassRole to the task roles this principal deploys.',
  },
  'passrole-cloudformation': {
    name: 'Create a stack with a role', reference: ['cloudformation-001'], ease: 0.9,
    advice: 'Scope iam:PassRole to a deployment role limited to the stacks it manages.',
  },
  'passrole-glue-endpoint': {
    name: 'Create a Glue development endpoint with a role', reference: ['glue-001'], ease: 0.85,
    advice: 'Remove glue:CreateDevEndpoint and scope iam:PassRole to the job roles in use.',
  },
  'passrole-glue-job': {
    name: 'Create a Glue job with a role', reference: ['glue-003', 'glue-004', 'glue-007'], ease: 0.88,
    advice: 'Scope iam:PassRole to the Glue roles this principal needs.',
  },
  'passrole-analytics': {
    name: 'Pass a role to a new analytics or batch workload', reference: ['braket-001', 'datapipeline-001', 'emrserverless-001', 'kinesisanalytics-001', 'omics-001'], ease: 0.85,
    advice: 'Limit iam:PassRole with iam:PassedToService to the services this principal really uses.',
  },
  'passrole-gamelift': {
    name: 'Pass a role to a new GameLift fleet', reference: ['gamelift-001'], ease: 0.75,
    advice: 'Limit iam:PassRole with iam:PassedToService to the services this principal really uses.',
  },
  'passrole-imagebuilder': {
    name: 'Pass a role to a new image build', reference: ['imagebuilder-001'], ease: 0.8,
    advice: 'Limit iam:PassRole to the instance role that image builds need.',
  },
  'passrole-glue-update': {
    name: 'Change the script and role of a Glue job', reference: ['glue-005', 'glue-006'], ease: 0.85,
    advice: 'Scope glue:UpdateJob to the jobs this principal owns, and iam:PassRole to the Glue roles it needs.',
  },
  'passrole-lambda-update': {
    name: 'Give an existing function another role', reference: [], ease: 0.88,
    advice: 'Scope lambda:UpdateFunctionConfiguration to the functions this principal owns, and iam:PassRole to their roles.',
  },
  'passrole-codebuild': {
    name: 'Create a build project with a role', reference: ['codebuild-001', 'codebuild-004'], ease: 0.88,
    advice: 'Scope iam:PassRole to the build roles this principal needs.',
  },
  'passrole-sagemaker': {
    name: 'Create a notebook or job with a role', reference: ['sagemaker-001', 'sagemaker-002', 'sagemaker-003'], ease: 0.88,
    advice: 'Scope iam:PassRole to the SageMaker roles this principal needs.',
  },
  'passrole-stepfunctions': {
    name: 'Create a state machine with a role', reference: ['stepfunctions-001'], ease: 0.88,
    advice: 'Scope iam:PassRole to the state machine roles this principal needs.',
  },
  'passrole-ssm-automation': {
    name: 'Run an automation document with a role', reference: ['ssm-003'], ease: 0.85,
    advice: 'Scope iam:PassRole to the automation roles this principal needs.',
  },
  'passrole-scheduler': {
    name: 'Schedule an API call with a role', reference: ['scheduler-001'], ease: 0.85,
    advice: 'Scope iam:PassRole to the scheduler roles this principal needs.',
  },
  'passrole-apprunner': {
    name: 'Create an App Runner service with a role', reference: ['apprunner-001'], ease: 0.85,
    advice: 'Scope iam:PassRole to the service roles this principal needs.',
  },
  'passrole-batch': {
    name: 'Submit a batch job with a role', reference: ['batch-001', 'batch-003'], ease: 0.85,
    advice: 'Scope iam:PassRole to the job roles this principal needs.',
  },
  'passrole-emr': {
    name: 'Start an EMR cluster with a role', reference: ['emr-001'], ease: 0.8,
    advice: 'Scope iam:PassRole to the EMR roles this principal needs.',
  },
  'passrole-agentcore': {
    name: 'Create an AgentCore code interpreter with a role', reference: ['bedrock-001', 'bedrock-003', 'bedrock-006'], ease: 0.85,
    advice: 'Scope iam:PassRole to the AgentCore roles this principal needs.',
  },
  'hijack-lambda': {
    name: 'Replace a function’s code', reference: ['lambda-003', 'lambda-004', 'lambda-005'], ease: 0.9,
    advice: 'Scope lambda:UpdateFunctionCode to the functions this principal owns.',
  },
  'hijack-agentcore': {
    name: 'Run code in an AgentCore environment', reference: ['bedrock-002', 'bedrock-004', 'bedrock-007', 'bedrock-008'], ease: 0.88,
    advice: 'Scope sessions and commands to the AgentCore resources this principal owns, and keep the roles of those resources small.',
  },
  'hijack-apprunner': {
    name: 'Redeploy an App Runner service', reference: ['apprunner-002'], ease: 0.85,
    advice: 'Scope apprunner:UpdateService to the services this principal owns.',
  },
  'hijack-batch-job': {
    name: 'Submit a job with another command', reference: ['batch-002'], ease: 0.88,
    advice: 'Scope batch:SubmitJob to the job definitions this principal needs. Whoever may submit a job chooses its command.',
  },
  'hijack-launch-template': {
    name: 'Rewrite a launch template', reference: ['ec2-005'], ease: 0.65,
    advice: 'Pin Auto Scaling groups to a template version, and scope ec2:CreateLaunchTemplateVersion and ec2:ModifyLaunchTemplate.',
  },
  'hijack-notebook-lifecycle': {
    name: 'Add a start script to a notebook', reference: ['sagemaker-005'], ease: 0.8,
    advice: 'Scope sagemaker:UpdateNotebookInstance to the notebooks this principal owns.',
  },
  'hijack-lambda-layer': {
    name: 'Attach a layer to a function', reference: [], ease: 0.8,
    advice: 'Scope lambda:UpdateFunctionConfiguration to the functions this principal owns, and restrict layers with lambda:Layer.',
  },
  'hijack-instance-ssh': {
    name: 'Push an SSH key to an instance', reference: ['ec2instanceconnect-003'], ease: 0.6,
    advice: 'Scope ec2-instance-connect:SendSSHPublicKey to the instances this principal operates.',
  },
  'hijack-glue-endpoint': {
    name: 'Add an SSH key to a Glue development endpoint', reference: ['glue-002'], ease: 0.85,
    advice: 'Remove glue:UpdateDevEndpoint, and delete development endpoints that are no longer needed.',
  },
  'hijack-instance-session': {
    name: 'Open a shell on an instance', reference: ['ssm-001'], ease: 0.92,
    advice: 'Scope ssm:StartSession by instance tag and give instances minimal roles.',
  },
  'hijack-instance-command': {
    name: 'Run a command on an instance', reference: ['ssm-002'], ease: 0.92,
    advice: 'Scope ssm:SendCommand by instance tag and by document.',
  },
  'hijack-instance-userdata': {
    name: 'Replace an instance’s startup script', reference: ['ec2-002'], ease: 0.75,
    advice: 'Remove ec2:ModifyInstanceAttribute from interactive roles.',
  },
  'hijack-container': {
    name: 'Execute a command in a container', reference: ['ecs-006'], ease: 0.88,
    advice: 'Scope ecs:ExecuteCommand to non-production clusters.',
  },
  'hijack-build': {
    name: 'Start a build with an overridden buildspec', reference: ['codebuild-002', 'codebuild-003'], ease: 0.92,
    advice: 'Restrict codebuild:StartBuild to the pipeline, and minimize the build role.',
  },
  'hijack-stack': {
    name: 'Update a stack that has a service role', reference: ['cloudformation-002', 'cloudformation-005'], ease: 0.88,
    advice: 'Scope cloudformation:UpdateStack to stacks whose service role is no more privileged than the caller.',
  },
  'hijack-notebook': {
    name: 'Open an existing notebook', reference: ['sagemaker-004'], ease: 0.92,
    advice: 'Scope sagemaker:CreatePresignedNotebookInstanceUrl to the caller’s own notebooks.',
  },
  'hijack-statemachine': {
    name: 'Rewrite a state machine', reference: ['stepfunctions-002'], ease: 0.85,
    advice: 'Scope states:UpdateStateMachine to the state machines this principal owns.',
  },
});

export type TechniqueId = keyof typeof TECHNIQUES;

/** `@` means "the resource that the calls create or take over". */
export type Call = [action: string, resource: string];

export interface PassRoleRule {
  technique: TechniqueId;
  /** Service principal the role must trust. */
  service: string;
  /** Value of iam:PassedToService, when it differs from the trusted service. */
  passedTo?: string;
  calls: Call[];
  /** What the calls create. Defaults to the resource of the first one. */
  creates?: string;
  /** Type of the existing resource that the calls modify, for rules that do not create one. */
  on?: string;
  /** At least one of these is needed to make the new resource run. */
  trigger?: Call[];
}

const arn = (service: string, resource: string): string => `arn:aws:${service}:{region}:{account}:${resource}`;

export const PASS_ROLE_RULES: PassRoleRule[] = [
  {
    technique: 'passrole-lambda', service: 'lambda.amazonaws.com',
    calls: [['lambda:CreateFunction', arn('lambda', 'function:*')]],
    trigger: [['lambda:InvokeFunction', '@'], ['lambda:CreateEventSourceMapping', '*'], ['lambda:AddPermission', '@']],
  },
  { technique: 'passrole-ec2', service: 'ec2.amazonaws.com', calls: [['ec2:RunInstances', arn('ec2', 'instance/*')]] },
  { technique: 'passrole-ec2-spot', service: 'ec2.amazonaws.com', calls: [['ec2:RequestSpotInstances', arn('ec2', 'spot-instances-request/*')]] },
  {
    technique: 'passrole-ecs', service: 'ecs-tasks.amazonaws.com',
    calls: [['ecs:RegisterTaskDefinition', arn('ecs', 'task-definition/*')]],
    trigger: [['ecs:RunTask', '@'], ['ecs:StartTask', '@'], ['ecs:CreateService', arn('ecs', 'service/*')]],
  },
  { technique: 'passrole-cloudformation', service: 'cloudformation.amazonaws.com', calls: [['cloudformation:CreateStack', arn('cloudformation', 'stack/*')]] },
  { technique: 'passrole-cloudformation', service: 'cloudformation.amazonaws.com', calls: [['cloudformation:CreateChangeSet', arn('cloudformation', 'stack/*')], ['cloudformation:ExecuteChangeSet', '@']] },
  {
    technique: 'passrole-glue-job', service: 'glue.amazonaws.com',
    calls: [['glue:CreateJob', arn('glue', 'job/*')]],
    trigger: [['glue:StartJobRun', '@'], ['glue:CreateTrigger', arn('glue', 'trigger/*')]],
  },
  { technique: 'passrole-glue-job', service: 'glue.amazonaws.com', calls: [['glue:CreateSession', arn('glue', 'session/*')], ['glue:RunStatement', '@']] },
  { technique: 'passrole-glue-update', service: 'glue.amazonaws.com', on: 'glue:job', calls: [['glue:UpdateJob', '@']], trigger: [['glue:StartJobRun', '@'], ['glue:CreateTrigger', arn('glue', 'trigger/*')]] },
  {
    technique: 'passrole-lambda-update', service: 'lambda.amazonaws.com', on: 'lambda:function',
    calls: [['lambda:UpdateFunctionConfiguration', '@'], ['lambda:UpdateFunctionCode', '@']],
    trigger: [['lambda:InvokeFunction', '@'], ['lambda:AddPermission', '@']],
  },
  { technique: 'passrole-glue-endpoint', service: 'glue.amazonaws.com', calls: [['glue:CreateDevEndpoint', arn('glue', 'devEndpoint/*')]] },
  {
    technique: 'passrole-codebuild', service: 'codebuild.amazonaws.com',
    calls: [['codebuild:CreateProject', arn('codebuild', 'project/*')]],
    trigger: [['codebuild:StartBuild', '@'], ['codebuild:StartBuildBatch', '@']],
  },
  {
    technique: 'passrole-sagemaker', service: 'sagemaker.amazonaws.com',
    calls: [['sagemaker:CreateNotebookInstance', arn('sagemaker', 'notebook-instance/*')], ['sagemaker:CreatePresignedNotebookInstanceUrl', '@']],
  },
  { technique: 'passrole-sagemaker', service: 'sagemaker.amazonaws.com', calls: [['sagemaker:CreateTrainingJob', arn('sagemaker', 'training-job/*')]] },
  { technique: 'passrole-sagemaker', service: 'sagemaker.amazonaws.com', calls: [['sagemaker:CreateProcessingJob', arn('sagemaker', 'processing-job/*')]] },
  { technique: 'passrole-stepfunctions', service: 'states.amazonaws.com', calls: [['states:CreateStateMachine', arn('states', 'stateMachine:*')], ['states:StartExecution', '@']] },
  { technique: 'passrole-ssm-automation', service: 'ssm.amazonaws.com', calls: [['ssm:CreateDocument', arn('ssm', 'document/*')], ['ssm:StartAutomationExecution', arn('ssm', 'automation-definition/*')]] },
  { technique: 'passrole-scheduler', service: 'scheduler.amazonaws.com', calls: [['scheduler:CreateSchedule', arn('scheduler', 'schedule/*')]] },
  { technique: 'passrole-apprunner', service: 'tasks.apprunner.amazonaws.com', calls: [['apprunner:CreateService', arn('apprunner', 'service/*')]] },
  { technique: 'passrole-batch', service: 'ecs-tasks.amazonaws.com', calls: [['batch:RegisterJobDefinition', arn('batch', 'job-definition/*')], ['batch:SubmitJob', '@']] },
  { technique: 'passrole-emr', service: 'ec2.amazonaws.com', calls: [['elasticmapreduce:RunJobFlow', '*']] },
  {
    technique: 'passrole-agentcore', service: 'bedrock-agentcore.amazonaws.com',
    creates: arn('bedrock-agentcore', 'code-interpreter-custom/*'),
    calls: [['bedrock-agentcore:CreateCodeInterpreter', '*'], ['bedrock-agentcore:StartCodeInterpreterSession', '@'], ['bedrock-agentcore:InvokeCodeInterpreter', '@']],
  },
  {
    technique: 'passrole-agentcore', service: 'bedrock-agentcore.amazonaws.com',
    creates: arn('bedrock-agentcore', 'runtime/*'),
    calls: [
      ['bedrock-agentcore:CreateAgentRuntime', '*'], ['bedrock-agentcore:CreateAgentRuntimeEndpoint', '@'],
      ['bedrock-agentcore:CreateWorkloadIdentity', arn('bedrock-agentcore', 'workload-identity-directory/*')], ['bedrock-agentcore:InvokeAgentRuntimeCommand', '@'],
    ],
  },
  {
    technique: 'passrole-agentcore', service: 'bedrock-agentcore.amazonaws.com',
    creates: arn('bedrock-agentcore', 'browser-custom/*'),
    calls: [['bedrock-agentcore:CreateBrowser', '*'], ['bedrock-agentcore:StartBrowserSession', '@'], ['bedrock-agentcore:ConnectBrowserAutomationStream', '*']],
  },
  { technique: 'passrole-analytics', service: 'braket.amazonaws.com', calls: [['braket:CreateJob', arn('braket', 'job/*')]] },
  {
    technique: 'passrole-analytics', service: 'emr-serverless.amazonaws.com',
    creates: arn('emr-serverless', '/applications/*'),
    calls: [['emr-serverless:CreateApplication', '*'], ['emr-serverless:StartJobRun', '@']],
  },
  {
    technique: 'passrole-analytics', service: 'kinesisanalytics.amazonaws.com',
    creates: arn('kinesisanalytics', 'application/*'),
    calls: [['kinesisanalytics:CreateApplication', '*'], ['kinesisanalytics:StartApplication', '@']],
  },
  { technique: 'passrole-analytics', service: 'omics.amazonaws.com', creates: arn('omics', 'workflow/*'), calls: [['omics:CreateWorkflow', '*'], ['omics:StartRun', '@']] },
  {
    technique: 'passrole-analytics', service: 'datapipeline.amazonaws.com',
    creates: arn('datapipeline', 'pipeline/*'),
    calls: [['datapipeline:CreatePipeline', '*'], ['datapipeline:PutPipelineDefinition', '@'], ['datapipeline:ActivatePipeline', '@']],
  },
  {
    technique: 'passrole-gamelift', service: 'gamelift.amazonaws.com',
    creates: arn('gamelift', 'build/*'),
    calls: [['gamelift:CreateBuild', '*'], ['gamelift:RequestUploadCredentials', '@'], ['gamelift:CreateFleet', '*']],
  },
  {
    technique: 'passrole-imagebuilder', service: 'ec2.amazonaws.com',
    calls: [
      ['imagebuilder:CreateComponent', arn('imagebuilder', 'component/*')], ['imagebuilder:CreateImageRecipe', arn('imagebuilder', 'image-recipe/*')],
      ['imagebuilder:CreateInfrastructureConfiguration', arn('imagebuilder', 'infrastructure-configuration/*')], ['imagebuilder:CreateImage', arn('imagebuilder', 'image/*')],
    ],
  },
];

export interface HijackRule {
  technique: TechniqueId;
  resourceType: string;
  /** `@` is the hijacked resource itself. */
  calls: Call[];
  /** Without one of these the attacker has to wait for the workload to run on its own. */
  trigger?: Call[];
}

export const HIJACK_RULES: HijackRule[] = [
  { technique: 'hijack-lambda', resourceType: 'lambda:function', calls: [['lambda:UpdateFunctionCode', '@']], trigger: [['lambda:InvokeFunction', '@'], ['lambda:AddPermission', '@']] },
  { technique: 'hijack-lambda-layer', resourceType: 'lambda:function', calls: [['lambda:UpdateFunctionConfiguration', '@']], trigger: [['lambda:InvokeFunction', '@'], ['lambda:AddPermission', '@']] },
  { technique: 'hijack-instance-ssh', resourceType: 'ec2:instance', calls: [['ec2-instance-connect:SendSSHPublicKey', '@']] },
  { technique: 'hijack-instance-session', resourceType: 'ec2:instance', calls: [['ssm:StartSession', '@']] },
  { technique: 'hijack-instance-command', resourceType: 'ec2:instance', calls: [['ssm:SendCommand', '@'], ['ssm:SendCommand', 'arn:aws:ssm:{region}::document/AWS-RunShellScript']] },
  { technique: 'hijack-instance-userdata', resourceType: 'ec2:instance', calls: [['ec2:StopInstances', '@'], ['ec2:ModifyInstanceAttribute', '@'], ['ec2:StartInstances', '@']] },
  { technique: 'hijack-container', resourceType: 'ecs:task', calls: [['ecs:ExecuteCommand', '@']] },
  { technique: 'hijack-build', resourceType: 'codebuild:project', calls: [['codebuild:StartBuild', '@']] },
  { technique: 'hijack-stack', resourceType: 'cloudformation:stack', calls: [['cloudformation:UpdateStack', '@']] },
  { technique: 'hijack-stack', resourceType: 'cloudformation:stack', calls: [['cloudformation:CreateChangeSet', '@'], ['cloudformation:ExecuteChangeSet', '@']] },
  { technique: 'hijack-glue-endpoint', resourceType: 'glue:devEndpoint', calls: [['glue:UpdateDevEndpoint', '@']] },
  { technique: 'hijack-notebook', resourceType: 'sagemaker:notebook-instance', calls: [['sagemaker:CreatePresignedNotebookInstanceUrl', '@']] },
  {
    technique: 'hijack-notebook-lifecycle', resourceType: 'sagemaker:notebook-instance',
    calls: [
      ['sagemaker:CreateNotebookInstanceLifecycleConfig', arn('sagemaker', 'notebook-instance-lifecycle-config/*')],
      ['sagemaker:StopNotebookInstance', '@'], ['sagemaker:UpdateNotebookInstance', '@'], ['sagemaker:StartNotebookInstance', '@'],
    ],
  },
  { technique: 'hijack-launch-template', resourceType: 'ec2:launch-template', calls: [['ec2:CreateLaunchTemplateVersion', '@'], ['ec2:ModifyLaunchTemplate', '@']] },
  { technique: 'hijack-apprunner', resourceType: 'apprunner:service', calls: [['apprunner:UpdateService', '@']] },
  { technique: 'hijack-batch-job', resourceType: 'batch:job-definition', calls: [['batch:SubmitJob', '@']] },
  { technique: 'hijack-agentcore', resourceType: 'bedrock-agentcore:code-interpreter-custom', calls: [['bedrock-agentcore:StartCodeInterpreterSession', '@'], ['bedrock-agentcore:InvokeCodeInterpreter', '@']] },
  { technique: 'hijack-agentcore', resourceType: 'bedrock-agentcore:runtime', calls: [['bedrock-agentcore:InvokeAgentRuntimeCommand', '@']] },
  { technique: 'hijack-agentcore', resourceType: 'bedrock-agentcore:runtime', calls: [['bedrock-agentcore:InvokeAgentRuntimeCommandShell', '@']] },
  { technique: 'hijack-agentcore', resourceType: 'bedrock-agentcore:browser-custom', calls: [['bedrock-agentcore:StartBrowserSession', '@'], ['bedrock-agentcore:ConnectBrowserAutomationStream', '*']] },
  { technique: 'hijack-statemachine', resourceType: 'states:stateMachine', calls: [['states:UpdateStateMachine', '@'], ['states:StartExecution', '@']] },
];

/**
 * Calls that give the caller use of a KMS key. AWS on grants: "Permission to create grants has security implications,
 * much like allowing the kms:PutKeyPolicy permission".
 */
export const KEY_CONTROL = ['kms:PutKeyPolicy', 'kms:CreateGrant'];

/** How the contents of a data store are read, and which call opens its resource policy. */
export const DATA_ACCESS: Record<string, { read: string[]; resource: string; via: string; write: string; rewritePolicy?: string }> = {
  's3:bucket': { read: ['s3:GetObject', 's3:GetObjectVersion'], resource: '@/*', via: 's3', write: 's3:PutObject', rewritePolicy: 's3:PutBucketPolicy' },
  'dynamodb:table': { read: ['dynamodb:Scan', 'dynamodb:Query', 'dynamodb:GetItem', 'dynamodb:BatchGetItem', 'dynamodb:PartiQLSelect'], resource: '@', via: 'dynamodb', write: 'dynamodb:PutItem', rewritePolicy: 'dynamodb:PutResourcePolicy' },
  'secretsmanager:secret': { read: ['secretsmanager:GetSecretValue'], resource: '@', via: 'secretsmanager', write: 'secretsmanager:PutSecretValue', rewritePolicy: 'secretsmanager:PutResourcePolicy' },
  'ssm:parameter': { read: ['ssm:GetParameter', 'ssm:GetParameters', 'ssm:GetParametersByPath', 'ssm:GetParameterHistory'], resource: '@', via: 'ssm', write: 'ssm:PutParameter' },
  'sqs:queue': { read: ['sqs:ReceiveMessage'], resource: '@', via: 'sqs', write: 'sqs:SendMessage', rewritePolicy: 'sqs:SetQueueAttributes' },
};
