<?php
require __DIR__ . '/vendor/autoload.php';

use Jumbojett\OpenIDConnectClient;

class oidc extends control
{
    public function login()
    {
        // OpenIDConnectClient will parse $_REQUEST, but $_REQUEST is unset by framework. So we need to rebuild it.
        parse_str(parse_url($_SERVER['REQUEST_URI'], PHP_URL_QUERY), $params);
        foreach ($params as $key => $value) {
            // error_log($key . "=>" . $value);
            $_REQUEST[$key] = $value;
        }

        // Prefer the explicit callback parameter so the identity provider's HTTP Referer cannot override it.
        $referer = isset($_REQUEST['referer']) ? $_REQUEST['referer'] : '';
        if (empty($referer)) {
            $referer = $this->server->http_referer;
        }
        $referer = $this->normalizeLocalReferer($referer);

        $last = $this->server->request_time;

        $oidc = new OpenIDConnectClient(
            $this->config->oidc->provider_url,
            $this->config->oidc->clientId,
            $this->config->oidc->clientSecret
        );

        if ($this->config->oidc->disableSSLVerify) {
            $oidc->setVerifyHost(false);
            $oidc->setVerifyPeer(false);
            $oidc->setHttpUpgradeInsecureRequests(false);
        }

        if (empty($referer)) {
            $oidc->setRedirectURL(common::getSysURL() . inlink('login'));
        } else {
            $oidc->setRedirectURL(common::getSysURL() . inlink('login') . "?referer=" . urlencode($referer));
        }

        try {
            $oidc->addScope($this->config->oidc->scopes);
            // $token = $oidc->requestClientCredentialsToken()->access_token;
            $oidc->authenticate();

            $accessToken = $oidc->getAccessTokenPayload();

            // Extract a unified authority list from OIDC access-token claims.
            $authorities = $this->extractAuthorities($accessToken);

            $user = $oidc->requestUserInfo();
        } catch (Exception $e) {
            die("oidc error:" . $e->getMessage());
        }
        $this->view->name = $user->name;
        $this->view->email = $user->email ?? '';
        $this->view->account = $user->preferred_username;
        $user->account = $user->preferred_username;

        // Grant administrator status when any configured authority is present.
        $adminRoleNames = $this->config->oidc->adminRoleName;
        if (!is_array($adminRoleNames)) {
            $adminRoleNames = array($adminRoleNames);
        }
        if (!empty(array_intersect($adminRoleNames, $authorities))) {
            $user->isAdmin = true;
        }

        $dbuser = $this->oidc->getBindUser($user->account);
        if (!$dbuser) {
            $this->view->error = "user not exist!";
            $this->oidc->createUser($user);
            $dbuser = $this->oidc->getBindUser($user->account);
        }

        $this->user = $this->loadModel('user');

        //设置登录信息
        $this->user->cleanLocked($dbuser->account);
        /* Authorize him and save to session. */
        $dbuser->admin = strpos($this->app->company->admins, ",{$dbuser->account},") !== false;
        $dbuser->rights = $this->user->authorize($dbuser->account);
        $dbuser->groups = $this->user->getGroups($dbuser->account);
        $dbuser->view = $this->user->grantUserView($dbuser->account, $dbuser->rights['acls']);
        $dbuser->last = date(DT_DATETIME1, $last);
        $dbuser->lastTime = $dbuser->last;
        $dbuser->modifyPassword = ($dbuser->visits == 0 and !empty($this->config->safe->modifyPasswordFirstLogin));
        if ($dbuser->modifyPassword) $dbuser->modifyPasswordReason = 'modifyPasswordFirstLogin';
        if (!$dbuser->modifyPassword and !empty($this->config->safe->changeWeak)) {
            $dbuser->modifyPassword = $this->loadModel('admin')->checkWeak($user);
            if ($dbuser->modifyPassword) $user->modifyPasswordReason = 'weak';
        }

        $userIP = helper::getRemoteIp();

        // 检测 last 字段的类型，兼容不同版本（int时间戳 或 datetime）
        // 通过查询表结构来判断字段类型
        $sql = "SHOW COLUMNS FROM " . TABLE_USER . " LIKE 'last'";
        $columnInfo = $this->dao->query($sql)->fetch();
        $isDatetimeField = (strpos($columnInfo->Type, 'datetime') !== false || strpos($columnInfo->Type, 'timestamp') !== false);

        $lastValue = $isDatetimeField ? date(DT_DATETIME1, $last) : $last;

        $this->dao->update(TABLE_USER)
            ->set('visits = visits + 1')
            ->set('ip')->eq($userIP)
            ->set('last')->eq($lastValue)
            ->where('account')->eq($dbuser->account)
            ->exec();

        $this->session->set('user', $dbuser);
        $this->app->user = $this->session->user;
        $this->loadModel('action')->create('user', $dbuser->id, 'login');

        $target = $this->resolveRedirectTarget($referer);
        if (empty($target)) {
            $target = $this->createLink($this->config->default->module);
        }

        echo js::locate($target, 'parent');
    }

    /**
     * Extract authorities from Keycloak and Casdoor access-token claims.
     */
    private function extractAuthorities($accessToken)
    {
        $authorities = array();

        // Keycloak realm roles.
        if (
            isset($accessToken->realm_access) &&
            isset($accessToken->realm_access->roles) &&
            is_array($accessToken->realm_access->roles)
        ) {
            $authorities = $accessToken->realm_access->roles;
        }

        // Casdoor groups.
        if (isset($accessToken->groups) && is_array($accessToken->groups)) {
            $authorities = array_merge($authorities, $accessToken->groups);
        }

        // Casdoor roles are objects, so use their names as authorities.
        if (isset($accessToken->roles) && is_array($accessToken->roles)) {
            foreach ($accessToken->roles as $role) {
                if (is_object($role) && isset($role->name)) {
                    $authorities[] = $role->name;
                } elseif (is_string($role)) {
                    $authorities[] = $role;
                }
            }
        }

        return array_values(array_unique($authorities));
    }

    /**
     * Normalize a referer to a local path. An empty result means it is not trusted.
     */
    private function normalizeLocalReferer($referer)
    {
        if (empty($referer) || !is_string($referer)) {
            return '';
        }

        $referer = trim($referer);
        if (preg_match('/[\x00-\x1F\x7F]/', $referer) || strpos($referer, '\\') !== false) {
            return '';
        }

        $parts = parse_url($referer);
        if ($parts === false) {
            return '';
        }

        // Full URLs are accepted only when they point to the current ZenTao host.
        if (isset($parts['host'])) {
            $sysURLParts = parse_url(common::getSysURL());
            if (empty($sysURLParts['host']) || strcasecmp($parts['host'], $sysURLParts['host']) !== 0) {
                return '';
            }
        }

        $path = isset($parts['path']) ? $parts['path'] : '/';
        if (empty($path)) {
            $path = '/';
        }

        // Only root-relative paths are allowed; protocol-relative URLs are rejected.
        if ($path[0] !== '/' || strpos($path, '//') === 0) {
            return '';
        }

        if (!empty($parts['query'])) {
            $path .= '?' . $parts['query'];
        }

        return $path;
    }

    /**
     * Resolve ZenTao's login URL to the business page encoded in its referer argument.
     */
    private function resolveRedirectTarget($referer)
    {
        $referer = $this->normalizeLocalReferer($referer);
        if (empty($referer)) {
            return '';
        }

        $parts = parse_url($referer);
        $path = isset($parts['path']) ? $parts['path'] : '';

        // PATH_INFO mode, for example: /user-login-Lw==.html.
        if (preg_match('~(?:^|/)user-login-([A-Za-z0-9_-]+={0,2})\.html$~i', $path, $matches)) {
            return $this->decodeLoginReferer($matches[1]);
        }

        // GET mode, for example: /index.php?m=user&f=login&referer=Lw==.
        $query = array();
        if (!empty($parts['query'])) {
            parse_str($parts['query'], $query);
        }

        if (
            isset($query['m'], $query['f']) &&
            strtolower($query['m']) === 'user' &&
            strtolower($query['f']) === 'login'
        ) {
            if (!empty($query['referer'])) {
                return $this->decodeLoginReferer($query['referer']);
            }

            return '';
        }

        // Never return to an authentication endpoint after OIDC has succeeded.
        if (preg_match('~/(?:user|oidc)-login(?:-|\.html|$)~i', $path)) {
            return '';
        }

        return $referer;
    }

    /**
     * Decode the URL-safe Base64 referer embedded in a ZenTao login URL.
     */
    private function decodeLoginReferer($encodedReferer)
    {
        $encodedReferer = rawurldecode($encodedReferer);
        $encodedReferer = strtr($encodedReferer, '-_', '+/');

        $remainder = strlen($encodedReferer) % 4;
        if ($remainder !== 0) {
            $encodedReferer .= str_repeat('=', 4 - $remainder);
        }

        $decoded = base64_decode($encodedReferer, true);
        if ($decoded === false) {
            return '';
        }

        return $this->normalizeLocalReferer($decoded);
    }
}
