#include "health_command.h"

void HealthCommand::Execute(ApiContext& context) const{
    context.Send(200, {{"service", "security-event-analyzer-api"}, {"status", "ok"}});
}
